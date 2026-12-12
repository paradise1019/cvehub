"""檢視頁面：總覽、比對結果、輸出報表、受影響主機、主機、歷年弱點、CVE、例外"""
import datetime
import functools
import ipaddress
import re

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .. import auth, cves, impact, osv_import, period, report, vex_import
from ..config import Config
from ..util import now
from ..vercmp import vercmp
from . import common
from .common import client_ip

bp = Blueprint("pages", __name__)
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


# 總覽的主機清單：可排序的欄位 → 排序鍵（同值時依主機名稱）
HOST_SORTS = {
    "hostname": lambda h: h["hostname"].lower(),
    "ip": lambda h: _ip_key(h["ip"]),
    "release": lambda h: h["release"] or "",
    "pro": lambda h: -1 if h["pro_attached"] is None else h["pro_attached"],
    "packages": lambda h: h["package_count"] or 0,
    "kernel": lambda h: _kernel_key(h),
    "critical": lambda h: h["c"]["critical"], "high": lambda h: h["c"]["high"],
    "medium": lambda h: h["c"]["medium"], "low": lambda h: h["c"]["low"],
    "reboot": lambda h: h["c"]["reboot"],
    "last_seen": lambda h: h["last_seen"] or "",
}
HOST_PER_PAGE = (50, 100)
HOST_SORT_GROUP = {"ip": lambda h: _ip_key(h["ip"])[0], "kernel": lambda h: _kernel_key(h)[0]}   # 分組（沒有值的）不論順序都排在後面
HOST_SORT_DESC_FIRST = {"packages", "critical", "high", "medium", "low", "reboot", "last_seen"}    # 第一次點就由大到小


_VKEY = functools.cmp_to_key(vercmp)


KERNEL_VERSION = re.compile(r"([0-9]+:)?[0-9][0-9A-Za-z.+~-]*")      # fullmatch：可以有 epoch（1:…）


def _kernel_key(h):
    """執行中 kernel 依版本排序（6.8.0-45 在 6.8.0-100 前面）。第一個值是分組：0＝版本、1＝不是版本格式的（kernel API 欄位設錯，
    依字串）、2＝畫面上沒有顯示版本的（過期、無資料…）；index() 不論順序都把 1、2 放在版本後面"""
    v = h["kernel_version"]
    if not (v and h["kernel_status"] in ("ok", "error")):
        return (2, "")
    return (0, _VKEY(v)) if KERNEL_VERSION.fullmatch(v) else (1, v)


def _ip_key(ip):
    """IP 依數值排序（10.0.0.9 在 10.0.0.10 前面）；空白或認不得的排最後"""
    try:
        a = ipaddress.ip_address(ip or "")
        return (0, a.version, int(a))
    except ValueError:
        return (1, 0, 0)


@bp.route("/")
def index():
    c = g.con
    empty = {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "": 0, "reboot": False}
    c.commit()                          # 前面（登入檢查）寫入的先送出，再開讀取交易
    with report.read_snapshot(c):       # 數量與主機清單看同一份資料（同步可能同時在寫入）
        per_host = report.host_overview_cached(c)
        hosts = [dict(h, c=per_host.get(h["id"], empty)) for h in c.execute("SELECT * FROM host WHERE active=1")]
        last = c.execute("SELECT * FROM sync_run ORDER BY id DESC LIMIT 5").fetchall()
    by_prio = {p: sum(h["c"][p] for h in hosts) for p in ("critical", "high", "medium", "low")}
    # 主機清單：篩選（名稱／IP、Ubuntu 版本、需重開機）、排序、分頁（每頁 50／100 台）
    a = request.args
    f = {"q": (a.get("q") or "").strip(), "release": a.get("release") or "", "reboot": "1" if a.get("reboot") == "1" else "",
         "sort": a.get("sort") if a.get("sort") in HOST_SORTS else "hostname", "dir": "desc" if a.get("dir") == "desc" else "asc",
         "per": a.get("per", type=int) if a.get("per", type=int) in HOST_PER_PAGE else HOST_PER_PAGE[0]}
    releases = sorted({h["release"] for h in hosts if h["release"]})
    shown = hosts
    if f["q"]:
        q = f["q"].lower()
        shown = [h for h in shown if any(q in (h[k] or "").lower() for k in ("hostname", "fqdn", "ip"))]
    if f["release"]:
        shown = [h for h in shown if h["release"] == f["release"]]
    if f["reboot"]:
        shown = [h for h in shown if h["c"]["reboot"]]
    shown.sort(key=lambda h: h["hostname"].lower())
    shown.sort(key=HOST_SORTS[f["sort"]], reverse=f["dir"] == "desc")
    if f["sort"] in HOST_SORT_GROUP:
        shown.sort(key=HOST_SORT_GROUP[f["sort"]])        # 穩定排序：依分組，組內維持上面的順序
    page_rows, page, pages = common.page(shown, f["per"])
    return render_template("index.html", desc_first=HOST_SORT_DESC_FIRST, hosts=page_rows, total_hosts=len(hosts), shown=len(shown), by_prio=by_prio,
                           last=last, f=f, releases=releases, per_page_options=HOST_PER_PAGE, page=page, pages=pages)


@bp.route("/findings")
def findings():
    f = common.finding_filters()
    rows = report.query_findings(g.con, **f)
    view = request.args.get("view", "detail")
    data = report.summary_by_host_cve(rows) if view == "summary" else rows
    fmt = request.args.get("format")
    if fmt == "csv":
        cols = ["hostname", "cve", "priority", "status", "packages", "first_seen", "exception"] if view == "summary" else report.COLUMNS
        return common.attachment(report.to_csv(data, cols), "text/csv", "cve-%s-%s.csv" % (view, common.stamp()))
    export_url = url_for("pages.findings", **dict(request.args.to_dict(), format="csv"))
    # 只看一台（hid）：顯示的名稱取自主機紀錄（不用網址的 host，名稱可能改過）；「改查全部主機」保留其他條件
    only = f["hid"] and g.con.execute("SELECT hostname FROM host WHERE id=?", (f["hid"],)).fetchone()
    all_hosts_url = url_for("pages.findings", **{k: v for k, v in request.args.to_dict().items() if k not in ("hid", "host")})
    return render_template("findings.html", rows=data, view=view, f=f, export_url=export_url, limit=2000,
                           only=only["hostname"] if only else f["hid"], all_hosts_url=all_hosts_url)


@bp.route("/period")
def period_report():
    """輸出報表：依 CVE 公開日期列出官方處理狀態；有 format=xlsx 時直接下載 Excel"""
    a = request.args
    today = datetime.date.today()
    quarters = common.quarters(today)
    f = {"from": a.get("from") or quarters[0][1], "to": a.get("to") or quarters[0][2],
         "min_priority": a.get("min_priority") if a.get("min_priority") in period.LEVELS else "medium",
         "status": a.get("status") if a.get("status") in dict(period.STATUS_FILTERS) else ""}
    try:
        f["from"], f["to"] = period.valid_date(f["from"]), period.valid_date(f["to"])
    except ValueError:
        abort(400)
    if f["from"] > f["to"]:
        abort(400)
    vex = vex_import.active_import(g.con)
    rows, summary = period.build(g.con, f["from"], f["to"], f["min_priority"], f["status"], have_vex=bool(vex))
    sort_cols = ["cve_id", "priority", "published", "package"] + [c for c, _ in period.RELEASES] + ["description"]
    sort_key = a.get("sort") if a.get("sort") in sort_cols else ""
    sort_dir = "desc" if a.get("dir") == "desc" else "asc"
    if sort_key:
        period.sort_rows(rows, sort_key, sort_dir == "desc")
    if a.get("format") == "xlsx":
        imp = osv_import.active_import(g.con)
        data = period.to_xlsx(rows, summary, f["from"], f["to"], f["min_priority"],
                              imp["file_mtime"] if imp else None, vex["file_mtime"] if vex else None, f["status"])
        return common.attachment(data, XLSX, period.filename(f["from"], f["to"]))
    sort_args = {"sort": sort_key, "dir": sort_dir} if sort_key else {}
    export_url = url_for("pages.period_report", **dict(f, format="xlsx", **sort_args))
    page_rows, page, pages = common.page(rows)
    return render_template("period.html", f=f, sort_key=sort_key, sort_dir=sort_dir, sort_args=sort_args, quarters=quarters,
                           summary=summary, rows=page_rows, page=page, pages=pages, total_rows=len(rows),
                           per_page=common.PER_PAGE, have_vex=bool(vex),
                           export_url=export_url, levels=period.LEVELS, releases=period.RELEASES,
                           status_filters=period.STATUS_FILTERS, statuses=vex_import.STATUSES,
                           label=vex_import.LABEL, label_en=vex_import.LABEL_EN, kinds=period.KINDS)


@bp.route("/impact")
def impact_page():
    """受影響主機：每個 CVE × 套件影響哪些主機"""
    a = request.args
    f = {"min_priority": a.get("min_priority") if a.get("min_priority") in period.LEVELS else "medium",
         "from": a.get("from") or "", "to": a.get("to") or "", "host": (a.get("host") or "").strip(),
         "cve": (a.get("cve") or "").strip().upper(), "state": a.get("state") if a.get("state") in ("pending", "nofix") else ""}
    for k in ("from", "to"):
        if f[k]:
            try:
                f[k] = period.valid_date(f[k])
            except ValueError:
                abort(400)
    rows = impact.affected(g.con, f["min_priority"], f["from"] or None, f["to"] or None, f["host"] or None,
                           f["cve"] or None, f["state"])
    if a.get("format") == "csv":
        data = [{impact.HEADERS.get(k, k): r[k] for k in impact.COLUMNS} for r in rows]
        return common.attachment(report.to_csv(data, [impact.HEADERS.get(k, k) for k in impact.COLUMNS]), "text/csv",
                                 "cve-impact-%s.csv" % common.stamp())
    export_url = url_for("pages.impact_page", **dict(f, format="csv"))
    page_rows, page, pages = common.page(rows)
    return render_template("impact.html", f=f, rows=page_rows, page=page, pages=pages, total_rows=len(rows),
                           per_page=common.PER_PAGE, export_url=export_url, levels=period.LEVELS, sample=impact.SAMPLE,
                           have_vex=bool(vex_import.active_import(g.con)), quarters=common.quarters(datetime.date.today()))


@bp.route("/host/<int:hid>")
def host(hid):
    h = g.con.execute("SELECT * FROM host WHERE id=?", (hid,)).fetchone() or abort(404)
    state = common.state_arg()
    rows = report.query_findings(g.con, state=state, hid=hid)
    return render_template("host.html", h=h, rows=rows, state=state)


@bp.route("/cves")
def cves_page():
    """歷年弱點：所有 CVE（參考 ubuntu.com/security/cves 的呈現）"""
    a = request.args
    rels = Config.UBUNTU_RELEASES
    f = {"q": (a.get("q") or "").strip()[:200], "year": a.get("year") if (a.get("year") or "").isdigit() else "",
         "priority": a.get("priority") if a.get("priority") in cves.LEVELS else "",
         "release": a.get("release") if a.get("release") in rels else "",
         "status": a.get("status") if a.get("status") in cves.OVERALL else "",
         "package": (a.get("package") or "").strip()[:100], "installed": "1" if a.get("installed") == "1" else ""}
    if cves.CVE_ID.match(f["q"]) and g.con.execute("SELECT 1 FROM vuln WHERE cve=?", (f["q"].upper(),)).fetchone():
        return redirect(url_for("pages.cve", cve=f["q"].upper()))           # 輸入完整的 CVE 編號：直接到 CVE 頁
    try:
        page = max(1, int(a.get("page", 1)))
    except ValueError:
        page = 1
    r = cves.search(g.con, q=f["q"], year=f["year"], priority=f["priority"], release=f["release"], status=f["status"],
                    installed_only=bool(f["installed"]), package=f["package"], page=page)
    return render_template("cves.html", f=f, r=r, levels=cves.LEVELS, releases=rels, overall=cves.OVERALL,
                           notice=cves.not_found_notice(g.con, f["q"]), per_page=cves.PER_PAGE)


@bp.route("/cve/<cve>")
def cve(cve):
    cve = cve.upper()
    v = g.con.execute("SELECT * FROM vuln WHERE cve=?", (cve,)).fetchone()
    official, hosts = impact.cve_detail(g.con, cve)
    return render_template("cve.html", cve=cve, v=v, official=official, hosts=hosts, releases=Config.UBUNTU_RELEASES,
                           label_en=vex_import.LABEL_EN, notice=cves.not_found_notice(g.con, cve),
                           have_vex=bool(vex_import.active_import(g.con)), states=impact.STATES)


@bp.route("/exceptions", methods=["GET", "POST"])
def exceptions():
    c = g.con
    if request.method == "POST":
        if request.form.get("delete"):
            try:
                eid = int(request.form["delete"])
            except ValueError:
                abort(400)
            with c:
                c.execute("DELETE FROM exception WHERE id=?", (eid,))
            auth.audit(c, g.user, client_ip(), "exception-delete", str(eid))
        else:
            hp, cv, reason = (request.form.get(k, "").strip() for k in ("host_pattern", "cve", "reason"))
            exp = request.form.get("expires_at", "").strip() or None
            if not (hp and cv and reason):
                abort(400)
            if exp:
                try:
                    datetime.date.fromisoformat(exp)
                except ValueError:
                    abort(400)
            with c:
                c.execute("INSERT INTO exception(host_pattern,cve,reason,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?)",
                          (hp, cv.upper(), reason, exp, g.user, now()))
            auth.audit(c, g.user, client_ip(), "exception-add", "%s %s %s" % (hp, cv.upper(), reason))
        return redirect(url_for("pages.exceptions"))
    return render_template("exceptions.html", rows=c.execute("SELECT * FROM exception ORDER BY id DESC").fetchall(),
                           today=datetime.date.today().isoformat())
