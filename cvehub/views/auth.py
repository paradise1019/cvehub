"""登入、登出、自己的帳號、帳號管理（管理員）"""
import datetime
import secrets
import time
import urllib.parse

from flask import Blueprint, abort, g, redirect, render_template, request, session, url_for

from .. import auth
from .common import client_ip

bp = Blueprint("auth", __name__)


def _safe_next(target):
    """登入後只導回本站的相對路徑"""
    t = urllib.parse.urlparse(target or "")
    if t.scheme or t.netloc or not t.path.startswith("/") or t.path.startswith("//"):
        return url_for("pages.index")
    return t.path + ("?" + t.query if t.query else "")


@bp.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST" and g.get("csrf_problem"):
        # token 不對（頁面是舊的、cookie 被換掉…）：不驗證密碼，重新顯示表單並換上可用的 token，再送一次就能登入
        # （原因只記在容器 log，不寫稽核紀錄：不需要帳號就能觸發，避免灌爆稽核紀錄）
        code = g.csrf_problem[0]
        if code == "no-cookie-https":          # 再試也沒用：要改連線方式或設定
            err = ("瀏覽器沒有送回登入用的 cookie：目前是 HTTP 連線，但設定要求 cookie 只走 HTTPS。"
                   "請改用 https:// 連線，或請管理員把 .env 的 WEB_COOKIE_SECURE 設成 false")
        elif code == "no-cookie":
            err = "登入頁已過期，已重新載入，請再輸入一次密碼（一直出現這個訊息時，請確認瀏覽器允許這個網站的 cookie）"
        else:
            err = "登入頁已過期，已重新載入，請再輸入一次密碼"
        return render_template("login.html", err=err, next=request.form.get("next", "")), 400
    if request.method == "POST":
        name = request.form.get("username", "")
        why = []
        u, err = auth.verify_login(g.con, name, request.form.get("password", ""), why)
        if u:
            session.clear()                  # 換一個新的 session（防 session fixation）
            session.update(uid=u["id"], ver=u["session_ver"], seen=int(time.time()), csrf=secrets.token_urlsafe(32))
            auth.audit(g.con, u["username"], client_ip(), "login")
            return redirect(_safe_next(request.form.get("next")))
        auth.audit(g.con, name[:64], client_ip(), "login-failed", "；".join(why) or err)
    return render_template("login.html", err=err, next=request.values.get("next", ""))


@bp.route("/logout", methods=["POST"])
def logout():
    auth.audit(g.con, g.user, client_ip(), "logout")
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/account", methods=["GET", "POST"])
def account():
    msg, err = "", ""
    if request.method == "POST":
        u, _ = auth.verify_login(g.con, g.user, request.form.get("current", ""))
        if not u:
            err = "目前的密碼不正確"
        elif request.form.get("new") != request.form.get("new2"):
            err = "兩次輸入的新密碼不一致"
        else:
            try:
                auth.set_password(g.con, u["id"], request.form.get("new", ""))
                session["ver"] = auth.get_user(g.con, u["id"])["session_ver"]     # 其他地方的登入失效，這裡保留
                auth.audit(g.con, g.user, client_ip(), "password-changed")
                msg = "密碼已更新；其他裝置上的登入已登出"
            except ValueError as e:
                err = str(e)
    return render_template("account.html", msg=msg, err=err)


@bp.route("/users", methods=["GET", "POST"])
def users():
    """帳號管理（管理員）"""
    c, msg, err = g.con, "", ""
    if request.method == "POST":
        act = request.form.get("action")
        try:
            if act == "add":
                auth.create_user(c, request.form.get("username", ""), request.form.get("password", ""), request.form.get("role", ""))
                detail = "%s（%s）" % (request.form.get("username", "").strip(), request.form.get("role"))
            else:
                uid = int(request.form.get("uid", "0"))
                target = auth.get_user(c, uid) or abort(400)
                if act == "password":
                    auth.set_password(c, uid, request.form.get("password", ""))
                elif act == "role":
                    auth.update_user(c, uid, role=request.form.get("role"))
                elif act in ("disable", "enable"):
                    auth.update_user(c, uid, active=(act == "enable"))
                else:
                    abort(400)
                detail = target["username"]
            auth.audit(c, g.user, client_ip(), "user-" + act, detail)
            msg = "已完成"
        except ValueError as e:
            err = str(e)
    rows = c.execute("SELECT * FROM users ORDER BY lower(username)").fetchall()
    logs = c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("users.html", rows=rows, logs=logs, roles=auth.ROLES, msg=msg, err=err,
                           min_len=auth.PASSWORD_MIN, now=datetime.datetime.now().isoformat(timespec="seconds"))
