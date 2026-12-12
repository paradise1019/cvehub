import contextlib
import io
import os
import unittest
from unittest import mock

from werkzeug.security import check_password_hash

from cvehub import auth, cli, jobs, scheduler
from cvehub.config import Config
from tests.helpers import TempEnv

PW = "correct horse battery"


def run(*argv, passwords=()):
    """執行 cli.main，getpass 依序回傳 passwords。回傳 (結束碼, stdout, stderr)"""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("getpass.getpass", side_effect=list(passwords)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class HashPasswordTest(unittest.TestCase):
    def test_ok(self):
        code, out, _ = run("hash-password", passwords=[PW, PW])
        self.assertEqual(code, 0)
        self.assertTrue(check_password_hash(out.strip(), PW))

    def test_too_short_follows_password_min(self):
        short = "x" * (auth.PASSWORD_MIN - 1)
        code, out, err = run("hash-password", passwords=[short, short])
        self.assertEqual((code, out), (1, ""))
        self.assertIn(str(auth.PASSWORD_MIN), err)
        with mock.patch.object(auth, "PASSWORD_MIN", 30):
            self.assertEqual(run("hash-password", passwords=[PW, PW])[0], 1)

    def test_mismatch(self):
        self.assertEqual(run("hash-password", passwords=[PW, PW + "!"])[0], 1)


class UserCommandTest(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv().__enter__()
        self.con = self.env.con

    def tearDown(self):
        self.env.__exit__()

    def user(self, name):
        return self.con.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()

    def test_add_defaults_to_viewer_and_can_log_in(self):
        code, out, _ = run("user-add", "alice", passwords=[PW, PW])
        self.assertEqual(code, 0)
        self.assertIn("alice", out)
        self.assertEqual(self.user("alice")["role"], "viewer")
        self.assertIsNotNone(auth.verify_login(self.con, "alice", PW)[0])
        self.assertEqual(tuple(self.con.execute("SELECT username, action FROM audit_log").fetchall()[-1]), ("cli", "user-add"))

    def test_add_rejects_bad_input(self):
        run("user-add", "alice", passwords=[PW, PW])
        self.assertEqual(run("user-add", "ALICE", passwords=[PW, PW])[0], 1)                 # 帳號不分大小寫
        self.assertEqual(run("user-add", "bob", "root", passwords=[PW, PW])[0], 1)           # 角色不對
        self.assertEqual(run("user-add", "bob", passwords=["short", "short"])[0], 1)         # 密碼太短
        self.assertEqual(run("user-add", "bob", passwords=[PW, PW + "!"])[0], 1)             # 兩次不一致
        self.assertIsNone(self.user("bob"))

    def test_passwd_changes_password_and_unlocks(self):
        run("user-add", "alice", "admin", passwords=[PW, PW])
        self.con.execute("UPDATE users SET locked_until='2999-01-01T00:00:00', failed_count=3 WHERE username='alice'")
        self.con.commit()
        new = PW + " again"
        self.assertEqual(run("user-passwd", "Alice", passwords=[new, new])[0], 0)
        u = self.user("alice")
        self.assertIsNone(u["locked_until"])
        self.assertIsNone(auth.verify_login(self.con, "alice", PW)[0])
        self.assertIsNotNone(auth.verify_login(self.con, "alice", new)[0])

    def test_role_disable_enable(self):
        run("user-add", "root", "admin", passwords=[PW, PW])
        run("user-add", "alice", passwords=[PW, PW])
        self.assertEqual(run("user-role", "alice", "admin")[0], 0)
        self.assertEqual(self.user("alice")["role"], "admin")
        self.assertEqual(run("user-disable", "alice")[0], 0)
        self.assertEqual(self.user("alice")["active"], 0)
        self.assertIsNone(auth.verify_login(self.con, "alice", PW)[0])
        self.assertEqual(run("user-enable", "alice")[0], 0)
        self.assertEqual(self.user("alice")["active"], 1)
        self.assertEqual(run("user-role", "alice", "owner")[0], 1)
        self.assertEqual(run("user-role", "alice")[0], 1)                                    # 少了角色

    def test_last_admin_is_kept(self):
        run("user-add", "root", "admin", passwords=[PW, PW])
        code, _, err = run("user-disable", "root")
        self.assertEqual(code, 1)
        self.assertIn("管理員", err)
        self.assertEqual(run("user-role", "root", "viewer")[0], 1)
        self.assertEqual((self.user("root")["role"], self.user("root")["active"]), ("admin", 1))

    def test_unknown_user_and_missing_name(self):
        code, _, err = run("user-passwd", "nobody")
        self.assertEqual(code, 1)
        self.assertIn("nobody", err)
        self.assertEqual(run("user-disable")[0], 1)
        self.assertEqual(run("user-frobnicate", "root")[0], 1)

    def test_list(self):
        run("user-add", "root", "admin", passwords=[PW, PW])
        run("user-add", "alice", passwords=[PW, PW])
        run("user-disable", "alice")
        code, out, _ = run("user-list")
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual([ln.split()[0] for ln in lines], ["alice", "root"])
        self.assertIn("停用", lines[0])
        self.assertIn("啟用", lines[1])


class OsvCheckTest(unittest.TestCase):
    """排程的放檔目錄檢查：有新檔（或資料格式較舊）才同步"""

    def setUp(self):
        self.env = TempEnv().__enter__()
        scheduler._reimport_tried = False
        self.run_job = mock.patch.object(jobs, "run_job", return_value=True).start()
        self.outdated = mock.patch("cvehub.osv_import.outdated", return_value=False).start()

    def tearDown(self):
        mock.patch.stopall()
        scheduler._reimport_tried = False
        self.env.__exit__()

    def drop(self, d, name):
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, name), "w").close()

    def test_nothing_to_do(self):
        self.drop(Config.OSV_INBOX_DIR, "notes.txt")             # 不是 .tar.xz 的不算
        scheduler._osv_check()
        self.run_job.assert_not_called()

    def test_new_osv_or_vex_file_syncs(self):
        for d in (Config.OSV_INBOX_DIR, Config.VEX_INBOX_DIR):
            with self.subTest(d=d):
                self.drop(d, "x.tar.xz")
                scheduler._osv_check()
                self.run_job.assert_called_once_with("sync")
                os.remove(os.path.join(d, "x.tar.xz"))
                self.run_job.reset_mock()

    def test_host_list_only_with_file_source(self):
        self.drop(Config.HOSTS_INBOX_DIR, "hosts.csv")
        scheduler._osv_check()                                   # HOST_SOURCE=landscape：放檔目錄的 CSV 不處理
        self.run_job.assert_not_called()
        with mock.patch.object(Config, "HOST_SOURCE", "file"):
            scheduler._osv_check()
        self.run_job.assert_called_once_with("sync")

    def test_outdated_data_reimports_once(self):
        self.outdated.return_value = True
        self.run_job.return_value = False                        # 同步正在執行：下次再試
        scheduler._osv_check()
        self.assertFalse(scheduler._reimport_tried)
        self.run_job.return_value = True
        scheduler._osv_check()
        self.assertTrue(scheduler._reimport_tried)
        self.assertEqual(self.run_job.call_count, 2)
        scheduler._osv_check()                                   # 試過一次就不再自動重匯（保存檔不見時不會一直同步）
        self.assertEqual(self.run_job.call_count, 2)


if __name__ == "__main__":
    unittest.main()
