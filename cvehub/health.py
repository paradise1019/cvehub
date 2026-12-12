"""/healthz 的檢查：只回狀態代碼與日期，不含任何主機或 CVE 資料"""
import datetime

from . import __version__, download, osv_import, sync, vex_import
from .config import Config
from .util import age_days


def check(con):
    """回傳 /healthz 的內容：{"status": "ok"｜"degraded", "problems": [代碼…], …}"""
    c, problems = con, []
    nowt = datetime.datetime.now()
    imp = osv_import.active_import(c)
    if not imp:
        problems.append("no_osv_data")
    elif imp["file_mtime"] and (nowt - datetime.datetime.fromisoformat(imp["file_mtime"])).days >= Config.OSV_STALE_WARN_DAYS:
        problems.append("osv_data_stale")
    last_ok = c.execute("SELECT finished_at FROM sync_run WHERE status='ok' ORDER BY id DESC LIMIT 1").fetchone()
    # 最後一次完成的同步（執行中的那筆還沒有結果：不能讓上一次的問題在同步期間暫時消失）
    last = c.execute("SELECT status, message FROM sync_run WHERE status<>'running' ORDER BY id DESC LIMIT 1").fetchone()
    if not last_ok:
        problems.append("never_synced")
    elif (nowt - datetime.datetime.fromisoformat(last_ok["finished_at"])).total_seconds() > Config.HEALTH_MAX_SYNC_AGE_HOURS * 3600:
        problems.append("sync_too_old")
    if last and last["status"] == "failed":
        problems.append("last_sync_failed")
    elif last and last["status"] == "ok" and last["message"]:
        problems.append("hosts_not_evaluated")    # 成功的同步只有在有主機比對失敗時才寫 message（run_sync）
    if c.execute("SELECT 1 FROM host WHERE active=1 AND kernel_status='error' LIMIT 1").fetchone():
        problems.append("kernel_api_error")
    if sync.uncompared_hosts(c):
        problems.append("hosts_release_not_compared")     # Ubuntu 版本不在 UBUNTU_RELEASES：比對不出任何弱點
    bad_imp = c.execute("SELECT status FROM osv_import ORDER BY id DESC LIMIT 1").fetchone()
    if bad_imp and bad_imp["status"] == "failed":
        problems.append("last_osv_import_failed")
    vex = vex_import.active_import(c)        # VEX 可以不匯入（輸出報表退回只分已修正／受影響），有匯入才檢查
    if vex and age_days(vex) >= Config.OSV_STALE_WARN_DAYS:
        problems.append("vex_data_stale")
    bad_vex = c.execute("SELECT status FROM vex_import ORDER BY id DESC LIMIT 1").fetchone()
    if bad_vex and bad_vex["status"] == "failed":
        problems.append("last_vex_import_failed")
    if download.failing():
        problems.append("cve_download_failing")
    return {"status": "ok" if not problems else "degraded", "problems": problems,
            "osv_file_date": imp["file_mtime"] if imp else None, "vex_file_date": vex["file_mtime"] if vex else None,
            "last_successful_sync": last_ok["finished_at"] if last_ok else None, "version": __version__}
