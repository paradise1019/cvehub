import base64
import io
import os
import re
import time
import unittest
import unittest.mock

from werkzeug.security import generate_password_hash

from cvehub import auth, osv_import, sync, vex_import
from cvehub.config import Config
from tests.helpers import RECORDS, TempEnv, make_osv_tar, make_vex_tar


def login(client, user, password):
    client.get("/login")
    with client.session_transaction() as s:
        tok = s["csrf"]
    return client.post("/login", data={"csrf": tok, "username": user, "password": password, "next": "/"},
                       headers={"Origin": "http://localhost"})


class WebTest(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv(WEB_AUTH_USER="admin", WEB_AUTH_PASSWORD_HASH=generate_password_hash("correct horse battery"),
                           OSV_STALE_WARN_DAYS=100000).__enter__()
        osv_import.import_file(self.env.con, make_osv_tar(os.path.join(self.env.dir.name, "o.tar.xz"), RECORDS))
        from cvehub import jobs, web
        self._run_job = jobs.run_job
        jobs.run_job = lambda kind, path=None: True       # 不在背景真的同步
        self.app = web.create_app(start_scheduler=False)
        self.c = self.app.test_client()
        self.auth = {}           # 已用 session 登入（舊測試沿用 headers=self.auth）
        self.assertEqual(login(self.c, "admin", "correct horse battery").status_code, 302)

    def post(self, url, data=None, headers=None, client=None):
        """帶 CSRF token 與同站 Origin 的 POST"""
        client = client or self.c
        with client.session_transaction() as s:
            tok = s.get("csrf", "")
        return client.post(url, data=dict(data or {}, csrf=tok), headers=dict({"Origin": "http://localhost"}, **(headers or {})))

    def tearDown(self):
        from cvehub import jobs
        jobs.run_job = self._run_job
        self.env.__exit__()

    def test_inbox_dirs_created_at_startup(self):
        # 全新安裝還沒上傳過任何檔案，放檔目錄就要在（README 叫使用者直接把檔案放進去）
        for d in (Config.OSV_INBOX_DIR, Config.VEX_INBOX_DIR, Config.HOSTS_INBOX_DIR):
            self.assertTrue(os.path.isdir(d), d)

    def test_unwritable_inbox_dir_warns(self):
        # 使用者用 root 建立的放檔目錄：容器移不走檔案，啟動時要在 log 提示怎麼改
        from cvehub import web
        real = os.access
        with unittest.mock.patch.object(web.os, "access", lambda p, m: p != Config.HOSTS_INBOX_DIR and real(p, m)), \
                self.assertLogs("cvehub.web", "WARNING") as logs:
            web.create_app(start_scheduler=False)
        self.assertEqual(len(logs.output), 1)
        self.assertIn(Config.HOSTS_INBOX_DIR, logs.output[0])
        self.assertIn("data/hosts-inbox", logs.output[0])

    def test_hosts_upload_only_in_file_mode(self):
        def csv_():
            return (io.BytesIO(b"hostname,release,package,version\nweb01,24.04,openssl,3.0.13-0ubuntu3\n"), "h.csv")
        self.assertNotIn("上傳主機清單", self.c.get("/data").get_data(as_text=True))
        self.assertEqual(self.post("/data", data={"kind": "hosts", "file": csv_()}).status_code, 400)    # landscape 模式不收
        Config.HOST_SOURCE = "file"
        try:
            self.assertIn("上傳主機清單", self.c.get("/data").get_data(as_text=True))
            self.assertEqual(self.post("/data", data={"kind": "hosts", "file": csv_()}).status_code, 302)
            self.assertEqual(len(os.listdir(Config.HOSTS_INBOX_DIR)), 1)
            bad = (io.BytesIO(b"x"), "h.txt")
            self.assertEqual(self.post("/data", data={"kind": "hosts", "file": bad}).status_code, 400)
        finally:
            Config.HOST_SOURCE = "landscape"

    def test_upload_while_database_busy(self):
        """OSV 匯入（單一交易）佔住寫入鎖時，上傳仍成功；稽核紀錄改記在 log"""
        import sqlite3
        from cvehub import db
        Config.HOST_SOURCE = "file"
        busy = db.connect()
        busy.execute("PRAGMA busy_timeout=0")
        try:
            busy.execute("BEGIN IMMEDIATE")
            with self.assertLogs("cvehub.auth", "WARNING"):
                with unittest.mock.patch("sqlite3.connect", wraps=lambda *a, **k: sqlite3.Connection(*a, **dict(k, timeout=0.1))):
                    r = self.post("/data", data={"kind": "hosts", "file": (io.BytesIO(b"hostname,release,package,version\n"), "h.csv")})
            self.assertEqual(r.status_code, 302)
        finally:
            busy.rollback()
            busy.close()
            Config.HOST_SOURCE = "landscape"

    def test_cookie_name_follows_host_port(self):
        from cvehub import web
        saved = (Config.WEB_HOST_PORT, Config.WEB_COOKIE_NAME)
        try:
            for port, want in (("8080", "cvehub_session"), ("8081", "cvehub_session_8081"),
                               ("127.0.0.1:9000", "cvehub_session_9000"), ("", "cvehub_session")):
                Config.WEB_HOST_PORT, Config.WEB_COOKIE_NAME = port, ""
                self.assertEqual(web.cookie_name(), want)
            Config.WEB_COOKIE_NAME = "mine"
            self.assertEqual(web.cookie_name(), "mine")
        finally:
            Config.WEB_HOST_PORT, Config.WEB_COOKIE_NAME = saved

    def test_site_label(self):
        """同一台主機有兩套時用 SITE_LABEL 分辨：每一頁（含登入頁）最上方與分頁標題；顏色只接受名稱或 #rrggbb"""
        page = self.c.get("/").get_data(as_text=True)
        self.assertNotIn('class="site"', page)                         # 沒設：和之前一樣
        Config.SITE_LABEL, Config.SITE_COLOR = "測試<b>", "green"
        page = self.c.get("/").get_data(as_text=True)
        self.assertIn('<div class="site" style="background:#1a7f37">測試&lt;b&gt;</div>', page)
        self.assertIn("<title>【測試&lt;b&gt;】", page)
        for bad in ("red;}body{display:none", "#12345", "#gggggg", "url(x)"):
            Config.SITE_COLOR = bad
            self.assertIn('style="background:#bc4c00"', self.c.get("/").get_data(as_text=True))   # 不認得：orange
        Config.SITE_COLOR = "#ABCDEF"
        self.assertIn('style="background:#abcdef"', self.c.get("/").get_data(as_text=True))
        anon = self.app.test_client().get("/login").get_data(as_text=True)
        self.assertIn('<div class="site" style="background:#abcdef">測試&lt;b&gt;</div>', anon)
        self.assertIn("cvehub 登入（測試&lt;b&gt;）", anon)

    def test_requires_login(self):
        anon = self.app.test_client()
        r = anon.get("/period?from=2026-01-01&to=2026-01-31")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login?next=", r.headers["Location"])
        self.assertEqual(anon.get("/api/status").status_code, 401)
        bad = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
        self.assertEqual(anon.get("/api/status", headers=bad).status_code, 401)
        ok = {"Authorization": "Basic " + base64.b64encode(b"admin:correct horse battery").decode()}
        self.assertEqual(anon.get("/api/status", headers=ok).status_code, 200)     # API 用 Basic Auth
        self.assertEqual(anon.get("/", headers=ok).status_code, 302)               # 網頁不接受 Basic Auth
        self.assertEqual(self.c.get("/").status_code, 200)

    def test_csrf(self):
        self.assertEqual(self.c.post("/sync", headers={"Origin": "http://localhost"}).status_code, 400)   # 沒有 token
        self.assertEqual(self.post("/sync", headers={"Origin": "http://evil.example.com"}).status_code, 403)
        self.assertEqual(self.post("/sync").status_code, 302)

    def test_xss_escaped(self):
        h = dict(self.auth, Origin="http://localhost")
        self.post("/exceptions", headers=h, data={"host_pattern": "x", "cve": "CVE-1", "reason": "<script>alert(1)</script>"})
        page = self.c.get("/exceptions", headers=self.auth).get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_healthz(self):
        r = self.c.get("/healthz")                      # 不需登入
        self.assertEqual(r.status_code, 503)
        self.assertIn("never_synced", r.get_json()["problems"])
        self.env.con.execute("INSERT INTO sync_run(started_at,finished_at,status) VALUES (?,?,'ok')", (sync.now(), sync.now()))
        self.env.con.commit()
        r = self.c.get("/healthz")
        self.assertEqual((r.status_code, r.get_json()["status"]), (200, "ok"))
        self.assertNotIn("hostname", r.get_data(as_text=True))
        self.env.con.execute("INSERT INTO host(landscape_id,hostname,release,kernel_status,active) VALUES (1,'h.example.com','24.04','error',1)")
        self.env.con.commit()
        r = self.c.get("/healthz")
        self.assertEqual((r.status_code, r.get_json()["problems"]), (503, ["kernel_api_error"]))
        self.env.con.execute("UPDATE host SET kernel_status='ok'")
        self.env.con.execute("INSERT INTO sync_run(started_at,finished_at,status,message) VALUES (?,?,'ok','比對失敗、維持上次結果的主機 1 台：x')",
                             (sync.now(), sync.now()))
        self.env.con.commit()
        r = self.c.get("/healthz")                      # 成功、但有主機比對失敗
        self.assertEqual((r.status_code, r.get_json()["problems"]), (503, ["hosts_not_evaluated"]))
        self.env.con.execute("INSERT INTO sync_run(started_at,status) VALUES (?,'running')", (sync.now(),))
        self.env.con.commit()
        r = self.c.get("/healthz")                      # 同步執行中：上一次的問題不能暫時消失
        self.assertEqual((r.status_code, r.get_json()["problems"]), (503, ["hosts_not_evaluated"]))

    def test_uncompared_release_shown(self):
        """Ubuntu 版本不在 UBUNTU_RELEASES 的主機：每頁提示、/healthz 回報（之前看起來像全部修好了）"""
        self.env.con.execute("INSERT INTO sync_run(started_at,finished_at,status) VALUES (?,?,'ok')", (sync.now(), sync.now()))
        self.env.con.execute("INSERT INTO host(landscape_id,hostname,release,kernel_status,active) VALUES (1,'old01','18.04','disabled',1)")
        self.env.con.commit()
        self.assertIn("hosts_release_not_compared", self.c.get("/healthz").get_json()["problems"])
        self.assertIn("old01", self.c.get("/").get_data(as_text=True))

    def test_bad_input_400_and_redirect(self):
        h = dict(self.auth, Origin="http://localhost")
        self.assertEqual(self.post("/exceptions", headers=h, data={"delete": "x"}).status_code, 400)
        self.assertEqual(self.post("/exceptions", headers=h, data={"host_pattern": "a", "cve": "b", "reason": "c", "expires_at": "bad"}).status_code, 400)
        r = self.post("/sync", headers={"Origin": "", "Referer": "http://localhost/period?x=1"})
        self.assertEqual(r.headers["Location"], "/period")
        from cvehub import report
        self.assertEqual(report.safe_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(report.safe_cell("ok"), "ok")
        self.assertEqual(report.safe_cell(3), 3)

    def test_findings_hid(self):
        self.assertEqual(self.c.get("/findings?hid=3x").status_code, 400)
        self.assertEqual(self.c.get("/findings?hid=0").status_code, 400)
        self.assertEqual(self.c.get("/findings?hid=%C2%B2").status_code, 400)       # Unicode 數字
        self.assertEqual(self.c.get("/findings?hid=99999999999999999999").status_code, 400)
        self.assertEqual(self.c.get("/findings?hid=").status_code, 200)             # 空白＝沒給
        body = self.c.get("/findings?hid=1&host=web01&priority=high").get_data(as_text=True)
        self.assertIn('name="hid" value="1"', body)                 # 查詢表單保留 hid，改條件後仍只看這一台
        self.assertIn("priority=high", body.split("改查全部主機")[0].rsplit("<a", 1)[1])   # 改查全部主機保留其他條件

    def test_overview_host_list_filter_sort_page(self):
        c = self.env.con
        now = "2026-11-04T00:00:00"
        for i in range(1, 121):         # 120 台：web001…web120，IP 10.0.0.1…；偶數台 22.04
            c.execute("INSERT INTO host(id, hostname, fqdn, ip, release, last_seen, kernel_status, active) VALUES (?,?,?,?,?,?,'ok',1)",
                      (i, "web%03d" % i, "web%03d.example.com" % i, "10.0.0.%d" % i, "22.04" if i % 2 == 0 else "24.04", now))
        # web007：2 個 high（其中一個在執行中的 kernel）＋1 個 critical；web009：1 個 high
        for hid, cve, prio, loc in [(7, "CVE-1", "high", "installed"), (7, "CVE-2", "high", "running-kernel"), (7, "CVE-3", "critical", "installed"),
                                    (9, "CVE-1", "high", "installed")]:
            c.execute("INSERT INTO finding(host_id,cve,package,location,priority,status,first_seen,last_seen) VALUES (?,?,'p',?,?,'fix-available',?,?)",
                      (hid, cve, loc, prio, now, now))
        c.commit()
        body = lambda url: self.c.get(url).get_data(as_text=True)
        rows = lambda b: re.findall(r'<a href="/host/\d+">(web\d+)</a>', b)
        p = body("/")
        self.assertEqual(len(rows(p)), 50)                                  # 預設每頁 50 台
        self.assertIn("第 1／3 頁", p)
        self.assertEqual(len(rows(body("/?per=100"))), 100)
        self.assertEqual(len(rows(body("/?per=100&page=2"))), 20)
        self.assertEqual(len(rows(body("/?per=7"))), 50)                     # 不是 50／100：用預設
        self.assertEqual(rows(body("/?sort=high&dir=desc"))[:2], ["web007", "web009"])
        self.assertEqual(rows(body("/?sort=critical&dir=desc"))[0], "web007")
        self.assertEqual(rows(body("/?sort=ip&dir=asc"))[:3], ["web001", "web002", "web003"])     # IP 依數值排序
        self.assertEqual(rows(body("/?sort=ip&dir=desc"))[0], "web120")
        self.assertEqual(rows(body("/?reboot=1")), ["web007"])
        self.assertEqual(rows(body("/?q=10.0.0.11")), ["web011", "web110", "web111", "web112", "web113", "web114", "web115", "web116", "web117", "web118", "web119"])
        self.assertEqual(len(rows(body("/?release=22.04&per=100"))), 60)
        self.assertIn("沒有符合的主機", body("/?q=nothing"))
        c.execute("UPDATE host SET kernel_version='6.8.0-' || (id % 50) || '.1' WHERE id <= 3")
        c.execute("UPDATE host SET kernel_version='unknown' WHERE id = 4")
        c.commit()
        for d in ("asc", "desc"):           # 版本在前；不是版本格式的、沒有值的不論順序都在後面
            got = rows(body("/?sort=kernel&per=100&dir=" + d))[:5]
            self.assertEqual(got, (["web001", "web002", "web003"] if d == "asc" else ["web003", "web002", "web001"]) + ["web004", got[4]])
            self.assertNotIn(got[4], ("web001", "web002", "web003", "web004"))
        self.assertEqual(self.c.get("/?sort=bogus&page=x").status_code, 200)
        nxt = re.search(r'<a href="([^"]+)">下一頁', body("/?sort=high&dir=desc&q=web")).group(1)       # 換頁保留排序與篩選
        self.assertTrue(all(x in nxt for x in ("sort=high", "dir=desc", "q=web", "page=2")), nxt)

    def test_download_status_and_button(self):
        from unittest import mock
        from cvehub import download
        self.assertEqual(self.post("/download").status_code, 400)                      # 沒開自動下載
        self.assertNotIn("自動下載", self.c.get("/data").get_data(as_text=True))
        with mock.patch.object(Config, "CVE_DATA_DOWNLOAD", True), \
                mock.patch("cvehub.scheduler.download_now") as job:
            page = self.c.get("/data").get_data(as_text=True)
            self.assertIn("自動下載：開啟", page)
            self.assertIn("尚未檢查", page)
            self.assertEqual(self.post("/download").status_code, 302)
            for _ in range(50):
                if job.called:
                    break
                time.sleep(0.05)
            self.assertTrue(job.called)
            download._save_state({"osv": {"first_checked_at": "2000-01-01T00:00:00", "checked_at": "2000-01-01T00:00:00", "result": "error", "message": "timeout"}})
            self.assertIn("cve_download_failing", self.c.get("/healthz").get_json()["problems"])
            self.assertIn("超過 48 小時", self.c.get("/data").get_data(as_text=True))

    def test_cves_page(self):
        body = lambda u: self.c.get(u).get_data(as_text=True)
        page = body("/cves")
        self.assertIn("歷年弱點", page)
        self.assertIn('class="tabs"', page)
        r = self.c.get("/cves?q=cve-2026-0001")
        self.assertEqual((r.status_code, r.headers["Location"].endswith("/cve/CVE-2026-0001")), (302, True))   # 完整編號直接到 CVE 頁
        page = body("/cves?q=CVE-2026-109518")
        self.assertIn("還沒有收錄 CVE-2026-109518", page)
        self.assertIn("https://ubuntu.com/security/CVE-2026-109518", page)
        self.assertIn("還沒有收錄", body("/cve/CVE-2026-109518"))
        self.assertNotIn("還沒有收錄", body("/cve/CVE-2026-0001"))
        for u in ("/cves?year=abc&priority=x&release=9&status=y&page=z", "/cves?installed=1&package=openssl&status=open"):
            self.assertEqual(self.c.get(u).status_code, 200)
        self.assertIn('href="/cves"', body("/"))                                     # 導覽列

    def test_csv_export(self):
        r = self.c.get("/findings?format=csv&view=summary", headers=self.auth)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_data(as_text=True).startswith("﻿hostname,cve"))



class PeriodWebTest(unittest.TestCase):
    setUp = WebTest.setUp
    tearDown = WebTest.tearDown
    post = WebTest.post

    def with_vex(self):
        make_vex_tar(os.path.join(self.env.dir.name, "v.tar.xz"), {
            "CVE-2026-0001": [("fixed", [("openssl", "noble")])],
            "CVE-2026-0003": [("needs-evaluation", [("curl", "noble")])],
            "CVE-2026-0002": [("fixed", [("openssl", "noble")])]})
        vex_import.import_file(self.env.con, os.path.join(self.env.dir.name, "v.tar.xz"))

    def test_period_page_and_xlsx(self):
        r = self.c.get("/period?from=2025-12-01&to=2026-01-31&min_priority=low", headers=self.auth)
        self.assertEqual(r.status_code, 200)
        page = r.get_data(as_text=True)
        self.assertIn("CVE-2026-0001", page)
        self.assertIn("尚未匯入 VEX", page)
        x = self.c.get("/period?from=2025-12-01&to=2026-01-31&format=xlsx", headers=self.auth)
        self.assertEqual(x.status_code, 200)
        self.assertTrue(x.data.startswith(b"PK"))          # xlsx 是 zip
        self.assertIn("cve-quarterly-20251201-20260131.xlsx", x.headers["Content-Disposition"])
        self.assertEqual(self.c.get("/period?from=bad&to=2026-01-31", headers=self.auth).status_code, 400)
        self.assertEqual(self.c.get("/period", headers=self.auth).status_code, 200)       # 預設本季

    def test_period_vex_and_filter(self):
        self.with_vex()
        base = "/period?from=2025-12-01&to=2026-01-31&min_priority=low"
        page = self.c.get(base, headers=self.auth).get_data(as_text=True)
        self.assertIn('s-needs-evaluation" title="Needs evaluation">待評估', page)
        self.assertNotIn("尚未匯入 VEX", page)
        page = self.c.get(base + "&status=needs-evaluation", headers=self.auth).get_data(as_text=True)
        self.assertIn("CVE-2026-0003", page)
        self.assertNotIn(">CVE-2026-0001<", page)

    def test_period_sort(self):
        base = "/period?from=2025-12-01&to=2026-01-31&min_priority=low"
        first = lambda q: re.search(r'<td class="nowrap"><a href="[^"]*">(CVE-[0-9-]+)</a>', self.c.get(base + q, headers=self.auth).get_data(as_text=True)).group(1)
        self.assertEqual(first("&sort=cve_id&dir=asc"), "CVE-2026-0001")
        self.assertEqual(first("&sort=cve_id&dir=desc"), "CVE-2026-0007")
        self.assertIn("▼", self.c.get(base + "&sort=cve_id&dir=desc", headers=self.auth).get_data(as_text=True))
        for col in ("priority", "published", "package", "ubuntu20", "ubuntu24", "description"):
            self.assertEqual(self.c.get(base + "&sort=" + col + "&dir=desc", headers=self.auth).status_code, 200)
        self.assertEqual(self.c.get(base + "&sort=evil", headers=self.auth).status_code, 200)   # 不認得的欄位忽略

    def test_impact_and_cve_pages(self):
        self.with_vex()
        c = self.env.con
        c.execute("INSERT INTO host(id, landscape_id, hostname, release, active) VALUES (1, 1, 'web01', '24.04', 1)")
        c.executemany("INSERT INTO host_package VALUES (1, ?, ?)", [("curl", "8.5.0-2ubuntu10"), ("libssl3t64", "3.0.13-0ubuntu3")])
        c.execute("INSERT INTO finding(host_id, cve, package, source, installed, fixed, status, location, action, priority, first_seen, last_seen) "
                  "VALUES (1, 'CVE-2026-0001', 'libssl3t64', 'openssl', '3.0.13-0ubuntu3', '3.0.13-0ubuntu3.4', 'fix-available', 'installed', 'upgrade', 'high', 'x', 'x')")
        c.commit()
        page = self.c.get("/impact?min_priority=low", headers=self.auth).get_data(as_text=True)
        self.assertIn("CVE-2026-0001", page)          # 待更新
        self.assertIn("CVE-2026-0003", page)          # 尚無修正（Needs evaluation）
        self.assertIn("s-needs-evaluation", page)
        page = self.c.get("/impact?min_priority=low&state=pending", headers=self.auth).get_data(as_text=True)
        self.assertNotIn("CVE-2026-0003", page)
        csv = self.c.get("/impact?min_priority=low&format=csv", headers=self.auth).get_data(as_text=True)
        self.assertIn("待更新主機", csv.splitlines()[0])
        page = self.c.get("/cve/cve-2026-0003", headers=self.auth).get_data(as_text=True)
        self.assertIn("web01", page)
        self.assertIn("尚無修正", page)
        page = self.c.get("/cve/CVE-2026-0005", headers=self.auth).get_data(as_text=True)
        self.assertIn("<td>linux</td>", page)
        self.env.con.execute("INSERT INTO affected(ecosystem,source,cve,fixed) VALUES ('Ubuntu:24.04:LTS','linux-aws','CVE-2026-0005',NULL)")
        self.env.con.commit()
        self.assertNotIn("linux-aws", self.c.get("/cve/CVE-2026-0005", headers=self.auth).get_data(as_text=True))   # 主機沒裝的變體不列
        page = self.c.get("/cve/CVE-2026-0002", headers=self.auth).get_data(as_text=True)
        self.assertIn("不受影響", page)               # 有裝 openssl、官方 Fixed、沒有待更新

    def test_impact_many_hosts_and_paging(self):
        self.with_vex()
        c = self.env.con
        for i in range(1, 8):          # 7 台都裝了 curl（CVE-2026-0003：待評估）
            c.execute("INSERT INTO host(id, landscape_id, hostname, release, active) VALUES (?, ?, ?, '24.04', 1)", (i, i, "web%02d" % i))
            c.execute("INSERT INTO host_package VALUES (?, 'curl', '8.5.0-2ubuntu10')", (i,))
        c.commit()
        page = self.c.get("/impact?min_priority=low", headers=self.auth).get_data(as_text=True)
        self.assertIn("7 台</b>：web01、web02、web03", page)
        self.assertNotIn("web04", page)                    # 只列 3 台，其餘點 CVE 頁
        self.assertIn("…等 7 台", page)
        csv = self.c.get("/impact?min_priority=low&format=csv", headers=self.auth).get_data(as_text=True)
        self.assertIn("web07", csv)                         # CSV 列全部
        self.assertIn("web07", self.c.get("/cve/CVE-2026-0003", headers=self.auth).get_data(as_text=True))
        from cvehub.views import common
        saved, common.PER_PAGE = common.PER_PAGE, 2
        try:
            p2 = self.c.get("/period?from=2025-12-01&to=2026-01-31&min_priority=low&page=2", headers=self.auth).get_data(as_text=True)
            self.assertIn("第 2／", p2)
            self.assertEqual(len(re.findall(r'<td class="nowrap"><a href="[^"]*/cve/', p2)), 2)
            self.assertEqual(self.c.get("/period?from=2025-12-01&to=2026-01-31&page=x", headers=self.auth).status_code, 200)
        finally:
            common.PER_PAGE = saved

    def test_data_page_upload(self):
        self.assertEqual(self.c.get("/osv", headers=self.auth).status_code, 302)
        self.assertEqual(self.c.get("/data", headers=self.auth).status_code, 200)
        h = dict(self.auth, Origin="http://localhost")
        r = self.post("/data", headers=h, data={"kind": "evil", "file": (io.BytesIO(b"x"), "a.tar.xz")})
        self.assertEqual(r.status_code, 400)



class AuthTest(unittest.TestCase):
    setUp = WebTest.setUp
    tearDown = WebTest.tearDown
    post = WebTest.post

    def test_bootstrap_from_env(self):
        u = self.env.con.execute("SELECT * FROM users").fetchall()
        self.assertEqual([(x["username"], x["role"]) for x in u], [("admin", "admin")])
        self.assertFalse(auth.bootstrap(self.env.con))          # 已有帳號就不再建立

    def test_login_lockout_and_open_redirect(self):
        anon = self.app.test_client()
        for _ in range(auth.LOCK_AFTER):
            self.assertIn(auth.FAIL_MSG, login(anon, "admin", "wrong").get_data(as_text=True))
        self.assertTrue(self.env.con.execute("SELECT locked_until FROM users WHERE username='admin'").fetchone()[0])
        r = login(anon, "admin", "correct horse battery")                                   # 鎖定中密碼對也不行
        self.assertEqual(r.status_code, 200)
        self.assertIn(auth.FAIL_MSG, r.get_data(as_text=True))
        self.assertIn(auth.FAIL_MSG, login(anon, "nobody", "x").get_data(as_text=True))     # 訊息都一樣，不透露帳號是否存在／被鎖定
        # 稽核紀錄要看得出真正原因（鎖定的時間點、鎖定中仍在嘗試）
        details = [r[0] for r in self.env.con.execute("SELECT detail FROM audit_log WHERE action='login-failed' ORDER BY id")]
        self.assertIn("帳號鎖定到", details[auth.LOCK_AFTER - 1])
        self.assertIn("帳號鎖定中", details[auth.LOCK_AFTER])
        self.assertIn("帳號不存在", details[-1])
        self.env.con.execute("UPDATE users SET active=0, locked_until=NULL WHERE username='admin'")
        self.env.con.commit()
        login(anon, "admin", "correct horse battery")
        self.assertEqual(self.env.con.execute("SELECT detail FROM audit_log WHERE action='login-failed' ORDER BY id DESC").fetchone()[0],
                         "帳號已停用")
        self.env.con.execute("UPDATE users SET active=1 WHERE username='admin'")
        self.env.con.commit()
        b = self.app.test_client()
        self.env.con.execute("UPDATE users SET locked_until=NULL")
        self.env.con.commit()
        b.get("/login")
        with b.session_transaction() as s:
            tok = s["csrf"]
        r = b.post("/login", data={"csrf": tok, "username": "admin", "password": "correct horse battery", "next": "https://evil.example.com/"},
                   headers={"Origin": "http://localhost"})
        self.assertEqual(r.headers["Location"], "/")                  # 不導到外部網址

    def test_unauthenticated_post_body_not_read(self):
        from flask import Request
        parsed = []

        class Spy(Request):                       # 記錄哪些請求真的解析了表單內容
            def _load_form_data(self):
                parsed.append(self.path)
                return super()._load_form_data()
        self.app.request_class = Spy
        anon = self.app.test_client()
        r = anon.post("/data", data={"kind": "osv", "file": (io.BytesIO(b"x" * 1024 * 1024), "a.tar.xz")},
                      headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 401)                                                  # 先擋未登入
        self.assertEqual(parsed, [])                                                          # 上傳內容完全沒被解析
        anon.get("/login")
        r = anon.post("/login", data={"username": "a", "password": "b" * 20000}, headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 413)                                                  # 登入表單太大不讀
        class Counting(io.BytesIO):              # 記錄伺服器實際從請求讀了多少位元組
            read_total = 0

            def read(self, n=-1):
                b = super().read(n)
                Counting.read_total += len(b)
                return b

            def readline(self, n=-1):
                b = super().readline(n)
                Counting.read_total += len(b)
                return b
        body = b"username=a&password=" + b"b" * 400000                                         # chunked：沒有 Content-Length
        r = anon.post("/login", input_stream=Counting(body), content_type="application/x-www-form-urlencoded",
                      headers={"Origin": "http://localhost", "Transfer-Encoding": "chunked"},
                      environ_overrides={"wsgi.input_terminated": True})
        self.assertIn(r.status_code, (400, 413))
        from cvehub import web
        self.assertLessEqual(Counting.read_total, web.LOGIN_MAX_BODY + 4096)                    # 最多只讀到上限附近

    def test_viewer_is_read_only(self):
        auth.create_user(self.env.con, "boss", "viewer-password-123", "viewer")
        v = self.app.test_client()
        self.assertEqual(login(v, "boss", "viewer-password-123").status_code, 302)
        self.assertEqual(v.get("/period?from=2026-01-01&to=2026-01-31&format=xlsx").status_code, 200)   # 可以下載報表
        page = v.get("/exceptions").get_data(as_text=True)
        self.assertNotIn('name="host_pattern"', page)
        self.assertNotIn("立即同步", page)
        self.assertEqual(self.post("/sync", client=v).status_code, 403)
        self.assertEqual(self.post("/exceptions", {"host_pattern": "a", "cve": "b", "reason": "c"}, client=v).status_code, 403)
        self.assertEqual(v.get("/users").status_code, 403)
        self.assertEqual(self.post("/account", {"current": "viewer-password-123", "new": "another-password-456",
                                                 "new2": "another-password-456"}, client=v).status_code, 200)
        self.assertEqual(login(self.app.test_client(), "boss", "another-password-456").status_code, 302)

    def test_admin_manages_users_and_sessions_invalidated(self):
        r = self.post("/users", {"action": "add", "username": "ops", "role": "viewer", "password": "short"})
        self.assertIn("至少 12", r.get_data(as_text=True))
        self.post("/users", {"action": "add", "username": "ops", "role": "viewer", "password": "ops-password-1234"})
        o = self.app.test_client()
        login(o, "ops", "ops-password-1234")
        self.assertEqual(o.get("/").status_code, 200)
        uid = self.env.con.execute("SELECT id FROM users WHERE username='ops'").fetchone()[0]
        self.post("/users", {"action": "disable", "uid": uid})
        self.assertEqual(o.get("/").status_code, 302)                 # 停用後原本的登入立即失效
        admin_id = self.env.con.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
        r = self.post("/users", {"action": "role", "uid": admin_id, "role": "viewer"})
        self.assertIn("至少要保留一個啟用中的管理員", r.get_data(as_text=True))
        log = [x["action"] for x in self.env.con.execute("SELECT action FROM audit_log")]
        self.assertIn("user-add", log)
        self.assertIn("user-disable", log)

    def test_idle_timeout_and_logout(self):
        with self.c.session_transaction() as s:
            s["seen"] = int(time.time()) - Config.WEB_SESSION_IDLE_MINUTES * 60 - 5
        self.assertEqual(self.c.get("/").status_code, 302)
        login(self.c, "admin", "correct horse battery")
        self.assertEqual(self.post("/logout").status_code, 302)
        self.assertEqual(self.c.get("/").status_code, 302)

    def test_secret_key_file(self):
        k1, k2 = auth.secret_key(), auth.secret_key()
        self.assertEqual(k1, k2)
        path = os.path.join(os.path.dirname(Config.DB_PATH), ".secret_key")
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")


class LoginFlowTest(unittest.TestCase):
    """真的瀏覽器會自己發的請求（/favicon.ico、/.well-known/…）不能換掉登入頁的 CSRF token"""
    setUp = WebTest.setUp
    tearDown = WebTest.tearDown

    def page_token(self, r):
        return re.search(r'name="csrf" value="([^"]+)"', r.get_data(as_text=True)).group(1)

    def submit(self, client, tok, password="correct horse battery"):
        return client.post("/login", data={"csrf": tok, "username": "admin", "password": password, "next": "/"},
                           headers={"Origin": "http://localhost"})

    def test_browser_side_requests_do_not_break_login(self):
        b = self.app.test_client()
        tok = self.page_token(b.get("/login"))
        self.assertEqual(b.get("/favicon.ico").status_code, 404)
        self.assertEqual(b.get("/.well-known/appspecific/com.chrome.devtools.json").status_code, 404)
        self.assertEqual(b.get("/robots.txt").status_code, 404)
        r = self.submit(b, tok)
        self.assertEqual((r.status_code, r.headers["Location"]), (302, "/"))

    def test_unknown_path_is_404_without_touching_session(self):
        b = self.app.test_client()
        b.get("/login")
        with b.session_transaction() as s:
            before = s["csrf"]
        r = b.get("/no-such-page")
        self.assertEqual(r.status_code, 404)
        self.assertNotIn("Set-Cookie", r.headers)
        with b.session_transaction() as s:
            self.assertEqual(s["csrf"], before)

    def test_stale_login_page_shows_form_again(self):
        b = self.app.test_client()
        b.get("/login")
        with self.assertLogs("cvehub.web", "WARNING") as logs:
            r = self.submit(b, "old-token-from-a-cached-page")
        self.assertEqual(r.status_code, 400)
        self.assertIn("登入頁已過期", r.get_data(as_text=True))
        self.assertIn("不一致", logs.output[0])
        self.assertEqual(self.submit(b, self.page_token(r)).status_code, 302)      # 再送一次就成功

    def test_csrf_failure_reasons_logged(self):
        b = self.app.test_client()                                                  # 沒有 cookie
        with self.assertLogs("cvehub.web", "WARNING") as logs:
            r = self.submit(b, "x")
        self.assertIn("沒有送出 cookie", logs.output[0])
        self.assertIn("cookie", r.get_data(as_text=True))
        b.set_cookie(self.app.config["SESSION_COOKIE_NAME"], "not-a-valid-signed-value")   # cookie 解不開
        with self.assertLogs("cvehub.web", "WARNING") as logs:
            self.submit(b, "x")
        self.assertIn("無法使用", logs.output[0])

    def test_secure_cookie_over_http_explains(self):
        self.app.config["SESSION_COOKIE_SECURE"] = True
        b = self.app.test_client()                         # 真的瀏覽器不會在 http 送出 Secure cookie：這裡直接不帶 cookie
        with self.assertLogs("cvehub.web", "WARNING"):
            r = self.submit(b, "x")
        self.assertIn("WEB_COOKIE_SECURE", r.get_data(as_text=True))

    def test_expired_login_gets_new_token(self):
        with self.c.session_transaction() as s:
            s["seen"] = 0
            tok = s["csrf"]
        self.assertEqual(self.c.get("/").status_code, 302)
        r = self.c.get("/login")
        self.assertNotEqual(self.page_token(r), tok)           # 登入時期的 token 不沿用到登入頁
        self.assertEqual(self.submit(self.c, self.page_token(r)).status_code, 302)

    def test_expired_login_then_login_page_and_other_tab(self):
        with self.c.session_transaction() as s:
            s["seen"] = 0                                      # 登入逾時
        tok = self.page_token(self.c.get("/login"))            # 直接開登入頁（書籤）
        self.assertEqual(self.c.get("/findings").status_code, 302)   # 另一個分頁同時載入
        self.assertEqual(self.submit(self.c, tok).status_code, 302)

    def test_anonymous_request_leaves_session_alone(self):
        b = self.app.test_client()
        tok = self.page_token(b.get("/login"))
        r = b.get("/findings")                                 # 未登入看別的頁面：轉到登入頁，但不送 Set-Cookie
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("Set-Cookie", r.headers)
        self.assertEqual(self.submit(b, tok).status_code, 302)

    def test_wrong_method_still_requires_login(self):
        b = self.app.test_client()
        self.assertEqual(b.get("/logout").status_code, 302)    # 405 之前先要求登入，不透露網址存在

    def test_no_store(self):
        for path in ("/login", "/", "/healthz"):
            self.assertEqual(self.c.get(path).headers.get("Cache-Control"), "no-store", path)
        self.assertIn('rel="icon" href="data:,"', self.c.get("/").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()

