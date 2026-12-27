"""Проверки обработки данных и отказов без изменения сети и настоящих служб."""
import importlib.util
import os
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


def load(path):
    spec = importlib.util.spec_from_file_location(path[:4], Path(__file__).resolve().parents[1] / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


srv = load("vsrv-admin.py")
cli = load("vcli-admin.py")


class StorageTests(unittest.TestCase):
    def test_bad_name_before_database_or_ssh(self):
        for name in ("", "..", "a/b", "a\\b", "имя\n", "a.", "AUX.txt", "a:b", "я" * 130):
            for command in (srv.cmd_add, srv.cmd_delete, srv.cmd_config):
                with self.subTest(name=name, cmd=command.__name__), patch.object(srv, "init_db") as db:
                    with self.assertRaises(RuntimeError):
                        command(SimpleNamespace(name=name, confirm=name))
                    db.assert_not_called()
            with self.assertRaises(RuntimeError):
                cli.private_config_target(name)
        self.assertEqual(srv.profile_filename("Дима-1"), cli.private_config_target("Дима-1"))

    def test_bad_saved_name_rejected_before_derivation(self):
        with patch.object(srv, "derive_public_key") as derive:
            with self.assertRaisesRegex(RuntimeError, "Имя"):
                srv.validate_user_rows([dict(name="a/b", privkey="", pubkey="", ip="")], "awg")
            derive.assert_not_called()

    def test_profile_is_atomic_and_uses_private_mode(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "CONF_DIR", tmp), \
                patch.object(srv, "build_client_config", return_value="образец"), \
                patch.object(srv, "atomic_root_bytes") as write:
            target = srv.write_client_config({"name": "alice"})
            self.assertEqual(target, Path(tmp) / "alice.conf")
            write.assert_called_once_with(target, "образец".encode(), mode=0o600)

    def test_forbidden_profile_object_before_delete(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "CONF_DIR", tmp), \
                patch.object(srv, "init_db") as db:
            (Path(tmp) / "alice.conf").mkdir()
            with self.assertRaises(RuntimeError):
                srv.cmd_delete(SimpleNamespace(name="alice", confirm="alice"))
            db.assert_not_called()

    def test_db_is_not_recreated_after_check(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "DB_PATH", str(Path(tmp) / "gone.db")), \
                patch.object(srv.os.path, "exists", return_value=True):
            with self.assertRaises((RuntimeError, sqlite3.Error)):
                srv.init_db()
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_invalid_database_does_not_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vpn#?.db" if os.name != "nt" else Path(tmp) / "vpn#.db"
            path.write_bytes(b"damaged" * 50)
            with patch.object(srv, "DB_PATH", str(path)), self.assertRaises((RuntimeError, sqlite3.Error)):
                srv.init_db(read_only=True)
            self.assertEqual(path.read_bytes(), b"damaged" * 50)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_database_and_journal_are_private(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "DB_PATH", str(Path(tmp) / "vpn.db")):
            with srv.init_db(create=True) as db:
                db.execute("INSERT INTO users(name,pubkey,privkey,ip) VALUES ('a','b','c','d')")
                if os.name == "posix":
                    for suffix in ("", "-journal"):
                        self.assertEqual(stat.S_IMODE(os.stat(srv.DB_PATH + suffix).st_mode), 0o600)
            db.close()

    def test_newer_server_not_replaced(self):
        for command in (cli.cmd_patch, cli.ensure_remote_version_compatible):
            with patch.object(cli, "get_remote_version", return_value="0.0.100"), \
                    patch.object(cli, "copy_server_module") as copy:
                with self.assertRaisesRegex(cli.VersionMismatchError, "новее"):
                    command(SimpleNamespace(reinstall=True, components=True))
                copy.assert_not_called()

    def test_installer_rejects_older_version_before_staging(self):
        with patch.dict(os.environ, SUDO_UID="1000", SUDO_USER="donpedro"):
            with self.assertRaisesRegex(RuntimeError, "Понижение"):
                srv._run_internal_install_module(["--source", "unused", "--sha256", "0"*64, "--version", "0.0.9"])

    def test_failed_version_read_does_not_mean_empty_server(self):
        with patch.object(cli, "ensure_sudo_nopasswd"), patch.object(cli, "copy_server_module") as copy, \
                patch.object(cli, "exec_remote", side_effect=["ok", "exists", RuntimeError("связь")]):
            with self.assertRaises(RuntimeError):
                cli.cmd_init(SimpleNamespace(no_amnezia=False))
            copy.assert_not_called()


class AdminRightsTests(unittest.TestCase):
    def test_init_does_not_grant_persistent_sudo_on_error(self):
        args = SimpleNamespace(no_amnezia=False, ssh_tty=False)
        with patch.object(cli, "exec_remote", side_effect=["ok", RuntimeError("связь")]) as remote, \
                patch.object(cli, "write_sudoers_file") as write, patch.object(cli, "copy_server_module") as copy:
            with self.assertRaisesRegex(RuntimeError, "не выдаёт"):
                cli.cmd_init(args)
            self.assertEqual(remote.call_count, 2)
            self.assertFalse(args.ssh_tty)
            write.assert_not_called()
            copy.assert_not_called()

    def test_temporary_sudo_cleaned_if_probe_fails(self):
        args = SimpleNamespace(user="donpedro", host="198.51.100.42")
        with patch.object(cli, "write_sudoers_file") as write, \
                patch.object(cli, "exec_remote", side_effect=KeyboardInterrupt), \
                patch.object(cli, "cleanup_temporary_sudo_trust") as cleanup:
            with self.assertRaises(KeyboardInterrupt):
                cli.setup_temporary_sudo_trust(args, "abc")
            cleanup.assert_called_once_with(args, write.call_args.args[1])

    def test_local_temporary_key_removed_on_lost_connection(self):
        args = SimpleNamespace(user="donpedro", host="198.51.100.42", auth="password", key=None)
        with patch.object(cli, "create_temp_keypair", return_value=("tmp", "key", "pub")), \
                patch.object(cli, "read_public_key_line", return_value="sample"), \
                patch.object(cli, "add_temporary_authorized_key_line", side_effect=RuntimeError("обрыв")), \
                patch.object(cli, "delete_temp_keypair") as remove:
            with self.assertRaisesRegex(RuntimeError, "обрыв"):
                cli.setup_temporary_ssh_trust(args, "abc")
            remove.assert_called_once_with("tmp")
            self.assertEqual(args.auth, "password")


class RecoveryTests(unittest.TestCase):
    def test_sync_interruption_or_secondary_failure_keeps_first_error(self):
        for error in (KeyboardInterrupt(), RuntimeError("проверка")):
            with self.subTest(error=type(error)), ExitStack() as stack:
                for method in ("prepare_internet_policy", "public_client_firewall_rules", "_apply_awg_peers",
                               "rebuild_policy_chains", "_verify_awg_before_open", "open_firewall_guard"):
                    stack.enter_context(patch.object(srv, method))
                stack.enter_context(patch.object(srv, "awg_interface_ownership", return_value="owned"))
                close = stack.enter_context(patch.object(srv, "close_firewall_guard",
                                                        side_effect=[None, RuntimeError("сохранение")]))
                stack.enter_context(patch.object(srv, "_verify_awg_ready", side_effect=error))
                with patch.object(srv.log, "error") as warning, self.assertRaises(type(error)) as caught:
                    srv._sync_awg_runtime_locked({})
                warning.assert_called_once()
                self.assertIs(caught.exception, error)
                self.assertEqual(close.call_count, 2)

    def test_revocation_on_both_implementations_requires_closed_guard(self):
        for implementation in ("kernel", "go"):
            for command, row in ((srv.cmd_block, ("pub", "ip", 1)), (srv.cmd_delete, ("pub", "ip"))):
                db = Mock()
                db.execute.return_value.fetchone.return_value = row
                with self.subTest(implementation=implementation, command=command), ExitStack() as stack:
                    for method, result in (("require_backend", "awg"), ("get_implementation", implementation),
                                           ("load_state_snapshot", {}), ("awg_interface_ownership", "owned"),
                                           ("init_db", db), ("checked_profile_path", Mock())):
                        stack.enter_context(patch.object(srv, method, return_value=result))
                    stack.enter_context(patch.object(srv, "close_firewall_guard", side_effect=RuntimeError("отказ")))
                    with self.assertRaisesRegex(RuntimeError, "отказ"):
                        command(SimpleNamespace(name="alice", confirm="alice"))
                    db.commit.assert_not_called()
                    self.assertEqual(db.execute.call_count, 1)

    def test_runtime_lock_releases_after_failure_and_limits_wait(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "LOCK_DIR", tmp), \
                patch.object(srv, "LOCK_PATH", str(Path(tmp) / "lock")):
            if srv.fcntl is None:
                with self.assertRaisesRegex(RuntimeError, "POSIX"), srv.runtime_lock():
                    self.fail("Захват без поддержки блокировок")
                return
            with self.assertRaisesRegex(RuntimeError, "первый"), srv.runtime_lock():
                with self.assertRaisesRegex(RuntimeError, "блокировк"), srv.runtime_lock(timeout=0):
                    self.fail("Одновременный вход")
                raise RuntimeError("первый")
            with srv.runtime_lock(timeout=0):
                pass

    def test_invalid_flags_are_not_rounded(self):
        row = dict(name="user", privkey="A"*43+"=", pubkey="B"*43+"=", ip="10.8.0.2",
                   admin=0, internet=0, blocked=0)
        with patch.object(srv, "derive_public_key", return_value=row["pubkey"]):
            srv.validate_user_rows([row], "awg")
            for field in ("admin", "internet", "blocked"):
                with self.assertRaisesRegex(RuntimeError, "флаг"):
                    srv.validate_user_rows([dict(row, **{field: 0.1})], "awg")

    def test_no_clients_needed_but_blocked_peer_is_not_ready(self):
        snapshot = dict(backend="awg", wg_bin="awg", server_public_key="pub",
                        users=[dict(blocked=1, pubkey="blocked", ip="10.8.0.3")])
        outputs = {"ip -d link show wg0": "amneziawg", "ip link show wg0": "wg0: <UP>",
                   "awg show wg0 public-key": "pub", "ip -4 -o addr show dev wg0": "1: wg0 inet 10.8.0.1/24",
                   "awg show wg0 listen-port": "51820", "awg show wg0 peers": "", "awg show wg0 allowed-ips": "",
                   "ss -ulnH 'sport = :51820'": "udp", "sysctl -n net.ipv4.ip_forward": "1"}
        with patch.object(srv, "run_cmd", side_effect=lambda cmd, **kw: outputs[cmd]), \
                patch.object(srv, "firewall_readiness_errors", return_value=[]):
            self.assertEqual(srv.runtime_readiness_errors(snapshot), [])
            for cmd, value in (("awg show wg0 peers", "blocked"), ("ip link show wg0", "<DOWN>"),
                               ("ip -4 -o addr show dev wg0", ""), ("awg show wg0 listen-port", "9"),
                               ("awg show wg0 allowed-ips", "blocked 10.8.0.3/32")):
                with patch.dict(outputs, {cmd: value}):
                    self.assertTrue(srv.runtime_readiness_errors(snapshot))


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(host="198.51.100.42", user="donpedro", name="alice",
                                    auth="password", debug=True, key=None, ssh_tty=True)

    def test_scp_and_ssh_check_server_even_with_password(self):
        for auth in ("key", "password"):
            self.args.auth = auth
            self.args.key = __file__
            with patch.object(cli, "run_local", side_effect=RuntimeError("отказ")) as scp, \
                    patch.object(cli, "exec_remote") as cleanup, patch.object(cli, "_validate_uploaded_server_module") as install:
                with self.assertRaises(RuntimeError):
                    cli.copy_server_module(self.args, "0.0.18")
                for command in (scp.call_args.args[0], cli.build_ssh_cmd(self.args)):
                    self.assertIn("StrictHostKeyChecking=yes", command)
                    self.assertIn("UpdateHostKeys=no", command)
                    self.assertNotIn("StrictHostKeyChecking=no", command)
                install.assert_not_called()
                self.assertEqual(cleanup.call_args.args[1][:2], ["rm", "-f"])

    def test_bad_destination_does_not_start_ssh(self):
        for host in ("", "-option", "foo bar", "foo@bar", "host:path", "a\nb"):
            self.args.host = host
            with self.assertRaises(RuntimeError):
                cli.build_ssh_cmd(self.args)

    def test_no_terminal_or_debug_for_export_and_no_output_on_failure(self):
        result = SimpleNamespace(returncode=255, stdout="secret-out", stderr="secret-err")
        with patch.object(cli.subprocess, "run", return_value=result) as run, patch.object(cli.log, "debug") as log:
            with self.assertRaises(RuntimeError) as caught:
                cli.exec_remote(self.args, ["sudo", "python3", cli.REMOTE_SCRIPT, "config", "alice"], stream_output=False)
            argv = run.call_args.args[0]
            self.assertIn("-T", argv)
            self.assertNotIn("-t", argv)
            self.assertNotIn("-v", argv)
            self.assertNotIn("secret", str(caught.exception))
            self.assertEqual(run.call_args.kwargs["stderr"], subprocess.PIPE)
            log.assert_not_called()

    def test_terminal_and_scp_timeout(self):
        with patch.object(cli.subprocess, "run", side_effect=subprocess.TimeoutExpired("test", 1)) as run:
            with self.assertRaisesRegex(RuntimeError, "SSH"):
                cli.exec_remote(self.args, ["true"], timeout=7)
            self.assertEqual(run.call_args.kwargs["timeout"], 7)
            with self.assertRaisesRegex(RuntimeError, "SCP"):
                cli.run_local(["scp", "test"])
            self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def profile(self, backend, params=None):
        with tempfile.TemporaryDirectory() as tmp, patch.object(srv, "WG_DIR", tmp), \
                patch.object(srv, "require_backend", return_value=backend), \
                patch.object(srv, "read_awg_params_file", return_value=params), \
                patch.object(srv, "read_listen_port", return_value=4387):
            (Path(tmp) / "wg0.public").write_text(srv.base64.b64encode(b"a"*32).decode())
            row = dict(ip="10.8.0.3", internet=0, privkey=srv.base64.b64encode(b"b"*32).decode())
            return srv.build_client_config(row, self.args.host)

    def test_own_export_round_trip(self):
        for backend, params in (("wg", None), ("awg", srv.generate_awg_params()), ("awg", srv.generate_awg31_params())):
            content = self.profile(backend, params)
            cli.validate_downloaded_config(content, self.args.host, backend)

    def test_invalid_awg_numbers_rejected_by_both_sides(self):
        for params in (srv.generate_awg_params(), srv.generate_awg31_params()):
            data = self.profile("awg", params)
            for field, value in (("Jc", "0"), ("Jmin", "1-2"), ("H2", str(params["H1"])),
                                 ("H3", "100-10"), ("S1", "65536")):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(RuntimeError):
                        srv.validate_awg_params(dict(params, **{field: value}))
                    bad = data.replace(f"{field} = {params[field]}\n", f"{field} = {value}\n")
                    with self.assertRaises(RuntimeError):
                        cli.validate_downloaded_config(bad, self.args.host, "awg")
        with self.assertRaises(RuntimeError):
            cli.validate_downloaded_config(data.replace("/32", ""), self.args.host, "awg")

    def test_export_of_corrupt_row_stops_before_output(self):
        db = Mock()
        db.execute.return_value.fetchone.return_value = dict(
            name="alice", ip="10.8.0.3", privkey="A"*43+"=", pubkey="B"*43+"=", admin=0, internet=0.1, blocked=0)
        with patch.object(srv, "init_db", return_value=db), patch.object(srv, "require_backend", return_value="awg"), \
                patch.object(srv, "get_implementation", return_value="go"), patch.object(srv, "require_go_components") as go, \
                patch.object(srv, "derive_public_key", return_value="B"*43+"="), patch.object(srv, "build_client_config") as build:
            with self.assertRaisesRegex(RuntimeError, "флаг"):
                srv.cmd_config(SimpleNamespace(name="alice", endpoint=self.args.host))
            db.close.assert_called_once()
            go.assert_called_once()
            build.assert_not_called()

    def test_invalid_export_preserves_previous_file(self):
        profile = self.profile("awg", srv.generate_awg31_params())
        for data in ("", "noise\n"+profile, profile+"PublicKey = secret\n", profile[:-4],
                     profile.replace("S3 = ", "Unknown = "), profile.replace(":4387", ":65536"),
                     profile.replace("10.8.0.0/24", "10.8.0.0/23"), self.profile("wg")):
            with patch.object(cli, "ensure_remote_version_compatible"), patch.object(cli, "get_remote_backend", return_value="awg"), \
                    patch.object(cli, "exec_remote", return_value=data), patch.object(cli, "save_private_config") as save:
                with self.assertRaises(RuntimeError) as caught:
                    cli.cmd_config(self.args)
                save.assert_not_called()
                self.assertNotIn("secret", str(caught.exception))
                self.assertNotIn("PrivateKey", str(caught.exception))

    def test_windows_acl_or_posix_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alice.conf"
            cli.save_private_config(path, "sample")
            if os.name == "nt":
                # Проверяем результат после атомарной замены независимо от кода записи.
                result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference='Stop'; $a=[IO.File]::GetAccessControl([IO.Path]::Combine($PWD.Path, 'alice.conf')); "
                    "if (!$a.AreAccessRulesProtected) {exit 2}; "
                    "$r=$a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]); "
                    "if ($r.Count -ne 2) {exit 3}; foreach ($i in $r) {"
                    "if ($i.IsInherited -or $i.IdentityReference.Value -notin @('S-1-3-4','S-1-5-18')) {exit 4}}"],
                    cwd=tmp, timeout=30, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
