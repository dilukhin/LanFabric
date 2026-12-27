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
