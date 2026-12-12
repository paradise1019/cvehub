"""各頁共用的小工具：分頁、查詢條件、下載回應、日期區間"""
import datetime
import os

from flask import Response, abort, request

PER_PAGE = 100


def client_ip():
    return request.remote_addr or ""


def save_complete(f, dest):
    """先寫成 .part 再改名：同步途中掃描放檔目錄時不會讀到寫一半的檔案"""
    f.save(dest + ".part")
    os.replace(dest + ".part", dest)


def page(rows, per_page=None):
    """(這一頁的列, 頁碼, 總頁數)；頁碼來自 ?page=，每頁列數預設 PER_PAGE"""
    per_page = per_page or PER_PAGE
    pages = max(1, (len(rows) + per_page - 1) // per_page)
    try:
        n = min(max(1, int(request.args.get("page", 1))), pages)
    except ValueError:
        n = 1
    return rows[(n - 1) * per_page:n * per_page], n, pages


def stamp():
    """下載檔名裡的時間：YYYYMMDD-HHMM"""
    return datetime.datetime.now().strftime("%Y%m%d-%H%M")


def attachment(data, mimetype, filename):
    """下載檔案的回應（檔名由程式產生，不含使用者輸入）"""
    return Response(data, mimetype=mimetype, headers={"Content-Disposition": "attachment; filename=" + filename})


def quarters(today):
    """今年與去年的各季 [(名稱, 起, 迄)]，新的在前；迄日不超過今天"""
    out = []
    for y in (today.year, today.year - 1):
        for q in (4, 3, 2, 1):
            start = datetime.date(y, 3 * q - 2, 1)
            if start > today:
                continue
            end = (datetime.date(y + (q == 4), (3 * q) % 12 + 1, 1) - datetime.timedelta(days=1))
            out.append(("%d Q%d" % (y, q), start.isoformat(), min(end, today).isoformat()))
    return out


def finding_filters():
    """比對結果的查詢條件（/findings 與 /api/findings 共用）"""
    a = request.args
    return {k: a.get(k) or None for k in ("host", "cve", "priority", "status", "package")} | {
        "state": state_arg(), "show_excepted": a.get("excepted", "1") == "1",
        "hid": hid_arg(a.get("hid"))}


def state_arg():
    """open／resolved／all；其他值（打錯）當成 open，不能變成沒有條件"""
    v = request.args.get("state")
    return v if v in ("open", "resolved", "all") else "open"


def hid_arg(v):
    """hid 格式不對時回 400，不能當成沒給（會變成全部主機）；空白＝沒給（和其他條件一樣）"""
    if not v:
        return None
    if not (v.isascii() and v.isdigit()) or not 0 < int(v) < 2 ** 63:
        abort(400)
    return int(v)
