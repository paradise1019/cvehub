"""監控（/healthz，不需登入）與 JSON API（/api/*，Basic Auth，見 web.authenticate）"""
from flask import Blueprint, g, jsonify, request

from .. import __version__, health, jobs, osv_import, report, vex_import
from . import common

bp = Blueprint("api", __name__)


@bp.route("/healthz")
def healthz():
    """正常回 200；有問題回 503。只回狀態，不含任何主機或 CVE 資料"""
    body = health.check(g.con)
    return jsonify(body), (200 if body["status"] == "ok" else 503)


@bp.route("/api/findings")
def api_findings():
    f = common.finding_filters()
    rows = report.query_findings(g.con, **f)
    if request.args.get("view") == "summary":
        rows = report.summary_by_host_cve(rows)
    return jsonify(rows)


@bp.route("/api/status")
def api_status():
    imp = osv_import.active_import(g.con)
    vex = vex_import.active_import(g.con)
    last = g.con.execute("SELECT * FROM sync_run ORDER BY id DESC LIMIT 1").fetchone()
    return jsonify({"version": __version__, "osv": dict(imp) if imp else None, "vex": dict(vex) if vex else None,
                    "last_sync": dict(last) if last else None, "job": jobs.status})
