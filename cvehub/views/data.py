"""資料匯入（OSV／VEX／主機清單上傳）、立即下載、立即同步"""
import datetime
import os
import threading
import urllib.parse

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .. import auth, download, jobs
from ..config import Config
from . import common
from .common import client_ip

bp = Blueprint("data", __name__)


@bp.route("/osv")
def osv():
    return redirect(url_for("data.data"))


@bp.route("/data", methods=["GET", "POST"])
def data():
    """資料匯入：OSV（比對主機用）與 VEX（官方狀態）"""
    if request.method == "POST":
        kind = request.form.get("kind")
        f = request.files.get("file")
        if kind == "hosts" and Config.HOST_SOURCE == "file" and f and f.filename.lower().endswith(".csv"):
            os.makedirs(Config.HOSTS_INBOX_DIR, exist_ok=True)
            common.save_complete(f, os.path.join(Config.HOSTS_INBOX_DIR, "hosts-upload-%s.csv" % datetime.datetime.now().strftime("%Y%m%d%H%M%S%f")))
            auth.audit(g.con, g.user, client_ip(), "upload-hosts", f.filename[:200])
            jobs.run_job("sync")
            return redirect(url_for("data.data"))
        if kind not in ("osv", "vex") or not f or not f.filename.endswith(".tar.xz"):
            abort(400)
        inbox = Config.OSV_INBOX_DIR if kind == "osv" else Config.VEX_INBOX_DIR
        os.makedirs(inbox, exist_ok=True)
        common.save_complete(f, os.path.join(inbox, "%s-all-upload-%s.tar.xz" % (kind, datetime.datetime.now().strftime("%Y%m%d%H%M%S"))))
        auth.audit(g.con, g.user, client_ip(), "upload-" + kind, f.filename[:200])
        jobs.run_job("sync")      # sync 會先檢查放檔目錄並匯入
        return redirect(url_for("data.data"))
    rows = g.con.execute("SELECT * FROM osv_import ORDER BY id DESC LIMIT 20").fetchall()
    vex_rows = g.con.execute("SELECT * FROM vex_import ORDER BY id DESC LIMIT 20").fetchall()
    host_rows = g.con.execute("SELECT * FROM host_import ORDER BY id DESC LIMIT 20").fetchall()
    return render_template("data.html", rows=rows, vex_rows=vex_rows, host_rows=host_rows,
                           dl_state=download.load_state(), dl_kinds=download.KINDS, dl_failing=download.failing())


@bp.route("/download", methods=["POST"])
def download_now():
    """立即下載 OSV／VEX（背景執行，結果看資料匯入頁）"""
    if not Config.CVE_DATA_DOWNLOAD:
        abort(400)
    from ..scheduler import download_now as job
    threading.Thread(target=job, daemon=True).start()
    auth.audit(g.con, g.user, client_ip(), "download")
    return redirect(url_for("data.data"))


@bp.route("/sync", methods=["POST"])
def sync_now():
    jobs.run_job("sync")
    auth.audit(g.con, g.user, client_ip(), "sync")
    ref = urllib.parse.urlparse(request.referrer or "")   # 只回到本站的頁面
    return redirect(ref.path if ref.netloc == request.host and ref.path.startswith("/") else url_for("pages.index"))
