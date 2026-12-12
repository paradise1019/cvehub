"""背景工作：同步／匯入（同時只跑一個）與總覽的預先計算

網頁（立即同步、上傳）與內建排程（scheduler）共用；之前放在 web.py，排程要 import web 才能用（循環 import）"""
import logging
import threading

from . import cves, db, osv_import, report, sync
from .lock import Busy, job_lock
from .util import now

log = logging.getLogger(__name__)
_lock = threading.Lock()
status = {"running": False, "message": ""}      # 網頁上方與 /api/status 顯示的工作狀態


def run_job(kind, path=None):
    """在背景執行同步或匯入（同時只會有一個在跑）。回傳是否有開始（已經有一個在跑時回 False）"""
    if not _lock.acquire(blocking=False):
        return False

    def work():
        status.update(running=True, message="%s 執行中…" % kind)
        con = None
        try:
            con = db.connect()          # 在 try 裡面：連不上資料庫時也要放開 _lock，否則之後的同步都會被略過
            with job_lock():
                if kind == "import" and path:
                    osv_import.import_file(con, path)
                    status["message"] = "OSV 匯入完成，開始重新比對…"
                sync.run_sync(con)
            warm_overview()                           # 先把總覽的數量算好，第一個開總覽的人不用等
            status["message"] = "%s 完成（%s）" % (kind, now())
        except Busy as e:
            status["message"] = "%s 略過：%s" % (kind, e)
        except Exception as e:
            status["message"] = "%s 失敗：%s" % (kind, e)
        finally:
            if con is not None:
                con.close()
            status["running"] = False
            _lock.release()
    threading.Thread(target=work, daemon=True).start()
    return True


def warm_overview():
    """在背景先算好總覽的數量、歷年弱點的整體狀態（失敗沒關係，開總覽時會再算；狀態篩選會提示整理中）"""
    con = None
    try:
        con = db.connect()
        report.host_overview_cached(con)
        cves.build_status(con, blocking=False)      # 別人正在算（同步）就不等
    except Exception as e:
        log.warning("總覽預先計算失敗（開總覽時會重算）：%s", e)
    finally:
        if con is not None:
            con.close()
