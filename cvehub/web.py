"""網頁與 API（Flask）：建立 app 與全站共用的登入、CSRF、快取設定；各頁的路由在 views/"""
import hmac
import logging
import os
import re
import secrets
import threading
import time
import urllib.parse

from flask import Flask, Response, abort, g, redirect, request, session, url_for
from werkzeug.exceptions import NotFound

from . import __version__, auth, db, jobs, osv_import, sync, views, vex_import
from .config import PRIO, Config, site_color
from .util import age_days
from .views.common import client_ip

log = logging.getLogger(__name__)


def cookie_name():
    """session cookie 名稱（瀏覽器的 cookie 不分 port：主機 port 不是 8080 時帶上 port，避免和同主機的其他網站衝突）"""
    if Config.WEB_COOKIE_NAME:
        return Config.WEB_COOKIE_NAME
    port = (Config.WEB_HOST_PORT or "8080").rsplit(":", 1)[-1]
    return "cvehub_session" if port == "8080" else "cvehub_session_" + re.sub(r"[^A-Za-z0-9]", "_", port)


LOGIN_MAX_BODY = 16 * 1024


def create_app(start_scheduler=True):
    logging.basicConfig(level=Config.LOG_LEVEL.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024     # OSV 檔約 50 MB
    if Config.WEB_BASE_PATH:
        app.config["APPLICATION_ROOT"] = Config.WEB_BASE_PATH
    con = db.connect()
    db.init(con)
    auth.bootstrap(con)
    con.close()
    # 放檔目錄一啟動就建立（容器以 /data 的擁有者執行），使用者可以直接把檔案放進去；
    # 用 root 自己建立的目錄，容器無法把處理完的檔案移走（同步會一直失敗）：啟動時提示
    for d in (Config.OSV_INBOX_DIR, Config.VEX_INBOX_DIR, Config.HOSTS_INBOX_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError as e:
            logging.getLogger(__name__).warning("無法建立放檔目錄 %s：%s", d, e)
            continue
        if not os.access(d, os.W_OK | os.X_OK):
            logging.getLogger(__name__).warning(
                "放檔目錄 %s 無法寫入（容器以 UID %d 執行），放進去的檔案處理完移不走、同步會失敗；"
                "在主機上把它改成 UID %d 擁有（例：sudo chown -R %d <安裝目錄>/data/%s）", d, os.getuid(), os.getuid(),
                os.getuid(), os.path.basename(d.rstrip("/")))
    app.secret_key = auth.secret_key()
    app.config.update(SESSION_COOKIE_NAME=cookie_name(), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=Config.WEB_COOKIE_SECURE or bool(Config.WEB_TLS_CERT))

    @app.before_request
    def authenticate():
        g.user, g.role = None, None
        if isinstance(request.routing_exception, NotFound):
            # 不存在的網址（瀏覽器自己要的 /favicon.ico、/.well-known/…、robots.txt）：直接 404，
            # 不碰 session、不轉到登入頁——否則會換掉登入頁的 CSRF token，登入一直「表單已過期」
            return None
        g.con = db.connect()
        ep = request.endpoint or ""
        if ep in ("api.healthz", "static"):          # 監控用，不需登入，只回健康狀態
            return None
        if request.path.startswith("/api/"):     # 給腳本用：Basic Auth（任何啟用中的帳號）
            a = request.authorization
            u, _ = auth.verify_login(g.con, a.username, a.password) if a else (None, "")
            if not u:
                return Response("需要登入", 401, {"WWW-Authenticate": 'Basic realm="cvehub-api"'})
            g.user, g.role = u["username"], u["role"]
            return None
        def csrf_problem():
            """防 CSRF：POST 必須來自同一個網站，並帶 session 裡的 token（這裡才會讀表單內容）。
            沒問題回傳 None；token 不對時回傳 (代碼, 說明)，說明也記在 log（方便查「表單已過期」）
            代碼：no-cookie-https（HTTP 連線卻設定 Secure cookie）、no-cookie、bad-cookie、no-token、mismatch"""
            src = request.headers.get("Origin") or request.headers.get("Referer") or ""
            if urllib.parse.urlparse(src).netloc != request.host:
                abort(403)
            sent, have = str(request.form.get("csrf", "")), session.get("csrf")
            if have and hmac.compare_digest(sent, str(have)):
                return None
            name = app.config["SESSION_COOKIE_NAME"]
            if name not in request.cookies:
                if app.config["SESSION_COOKIE_SECURE"] and not request.is_secure \
                        and request.headers.get("X-Forwarded-Proto", "").lower() != "https":
                    code, why = "no-cookie-https", ("瀏覽器沒有送出 cookie %s：設定要求 cookie 只走 HTTPS"
                                                     "（WEB_COOKIE_SECURE／WEB_TLS_CERT），但目前是 HTTP 連線" % name)
                else:
                    code, why = "no-cookie", "瀏覽器沒有送出 cookie %s（登入逾時被清掉，或瀏覽器沒有存／不送 cookie）" % name
            elif not have:
                code, why = "bad-cookie", "cookie %s 無法使用（簽章不符或已過期，例如重新安裝換了金鑰）" % name
            elif not sent:
                code, why = "no-token", "表單沒有 token"
            else:
                code, why = "mismatch", "表單的 token 和 cookie 不一致（頁面是舊的，或 session 被換掉了）"
            log.warning("CSRF 檢查失敗：%s %s 來自 %s：%s", request.method, request.path, client_ip(), why)
            return code, why

        def current_user():
            """session 對應的有效帳號；沒登入，或已失效（閒置、改密碼、停用、帳號不存在）時回傳 None"""
            if "uid" not in session:
                return None
            u = auth.get_user(g.con, session.get("uid", 0))
            idle = time.time() - session.get("seen", 0) > Config.WEB_SESSION_IDLE_MINUTES * 60
            if not u or not u["active"] or u["session_ver"] != session.get("ver") or idle:
                return None
            return u

        if ep == "auth.login":
            if request.method == "GET" and "uid" in session and not current_user():
                session.clear()                      # 登入頁一律拿新的 token，不沿用失效登入的 token
            if request.method == "POST":
                # 登入表單很小：這個請求最多讀 LOGIN_MAX_BODY（有 Content-Length 超過就 413；chunked 讀到上限就停）
                request.max_content_length = LOGIN_MAX_BODY
                g.csrf_problem = csrf_problem()      # 登入頁自己處理：重新顯示表單（換上可用的 token），不驗證密碼
            return None
        # 先確認已登入、有權限，才讀 POST 的內容（未登入的上傳不會被解析或寫到磁碟）
        u = current_user()
        if not u:
            # 原本登入、現在失效（閒置、改密碼、停用）：整個清掉，之後換新的 token。
            # 從沒登入過的 session 不動：未登入的請求不能換掉登入頁正在用的 token
            if "uid" in session:
                session.clear()
            if request.method == "GET":
                return redirect(url_for("auth.login", next=request.full_path if request.query_string else request.path))
            abort(401)
        g.user, g.role = u["username"], u["role"]
        if g.role != "admin" and (request.method == "POST" and ep not in ("auth.logout", "auth.account") or ep == "auth.users"):
            abort(Response("需要管理權限", 403))
        if request.method == "POST":
            bad = csrf_problem()
            if bad:
                abort(Response("表單已過期，請重新整理頁面再試一次（%s）" % bad[1], 400))
        session["seen"] = int(time.time())

    @app.after_request
    def no_store(resp):
        # 頁面含 CSRF token 與主機、弱點資料：瀏覽器與中間的代理都不要快取（快取的舊登入頁也會造成「表單已過期」）
        if request.endpoint != "static":
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    def _csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.teardown_request
    def close(_exc):
        c = g.pop("con", None)
        if c:
            c.close()

    @app.context_processor
    def ctx():
        imp = osv_import.active_import(g.con) if "con" in g else None
        vex = vex_import.active_import(g.con) if "con" in g else None
        return {"osv": imp, "osv_stale": age_days(imp) >= Config.OSV_STALE_WARN_DAYS, "vex": vex,
                "osv_outdated": osv_import.outdated(g.con) if "con" in g else False,
                "vex_stale": age_days(vex) >= Config.OSV_STALE_WARN_DAYS,
                "data_gap": abs(age_days(imp) - age_days(vex)) if imp and vex else 0,
                "job": jobs.status, "version": __version__, "PRIO": PRIO, "cfg": Config,
                "user": g.get("user"), "role": g.get("role"), "is_admin": g.get("role") == "admin",
                "role_label": auth.ROLE_LABEL, "csrf_token": _csrf,
                "site_label": Config.SITE_LABEL, "site_color": site_color() if Config.SITE_LABEL else "",
                "uncompared": sync.uncompared_hosts(g.con) if "con" in g and g.get("user") else []}

    views.register(app)

    if start_scheduler:
        from .scheduler import start
        start()
        threading.Thread(target=jobs.warm_overview, daemon=True).start()     # 啟動後第一個開總覽的人不用等
    return app
