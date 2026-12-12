"""低層共用小工具（sync、匯入、auth 都用；不 import 其他 cvehub 模組，避免循環 import）"""
import datetime
import glob
import hashlib
import lzma
import os
import re
import shutil
import tarfile


def now():
    """現在的本地時間，ISO 8601 到秒（資料庫裡的時間欄位都用這個格式）"""
    return datetime.datetime.now().isoformat(timespec="seconds")


def age_days(imp):
    """匯入紀錄（osv_import／vex_import）的檔案日期距今幾天；沒有紀錄或沒有日期時 0"""
    if not imp or not imp["file_mtime"]:
        return 0
    return (datetime.datetime.now() - datetime.datetime.fromisoformat(imp["file_mtime"])).days


def sha256_file(path):
    """檔案的 sha256（分段讀，大檔案也不會一次讀進記憶體）"""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def norm_release(r):
    """24.04、"Ubuntu 22.04.5 LTS" → 版本號"""
    m = re.search(r"(\d+\.\d+)", str(r or ""))
    return m.group(1) if m else ""


def parse_time(s, utc=False):
    """ISO 8601 → 本地時間（naive）；utc=True 時換成 UTC（沒帶時區的視為本地時間）。格式不對或超出範圍回傳 None"""
    try:
        t = datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        if utc:
            return t.astimezone(datetime.timezone.utc)
        return t.astimezone().replace(tzinfo=None) if t.tzinfo else t
    except (ValueError, OverflowError):
        return None


# 匯入時「檔案內容有問題」的錯誤（格式、筆數不足、壞掉的壓縮檔、JSON 結構不對）：這種檔案移出放檔目錄（failed-），
# 不再重試，也不會擋住後面的檔案（自動下載會再抓新的）；資料庫忙、磁碟滿這類錯誤把檔案留在放檔目錄，下次再試
CONTENT_ERRORS = (ValueError, tarfile.TarError, lzma.LZMAError, EOFError, KeyError, TypeError, AttributeError, IndexError)
FAILED_KEEP = 3                     # 保存目錄裡 failed- 檔最多留幾份（另外算，不會擠掉正常的保存檔）


def prune_archive(archive, keep, pattern="*.tar.xz"):
    """保存目錄：正常的檔案留最新 keep 份（0＝不刪），failed- 的留最新 FAILED_KEEP 份"""
    files = sorted(glob.glob(os.path.join(archive, pattern)), key=os.path.getmtime)
    good = [f for f in files if not os.path.basename(f).startswith("failed-")]
    bad = [f for f in files if os.path.basename(f).startswith("failed-")]
    for old in (good[:-keep] if keep > 0 else []) + bad[:-FAILED_KEEP]:
        os.remove(old)


def archive_name(path, failed=False):
    """放檔目錄的檔案移到保存目錄時的檔名：前面加日期（已有就不加）；內容有問題的再加 failed-"""
    name = os.path.basename(path)
    if not (len(name) > 9 and name[:8].isdigit() and name[8] == "-"):
        name = "%s-%s" % (datetime.date.today().strftime("%Y%m%d"), name)
    return ("failed-" + name) if failed else name


def process_inbox(files, archive_dir, keep, handle, errors=CONTENT_ERRORS, name=archive_name, pattern="*.tar.xz",
                  reraise=True):
    """依序處理放檔目錄的檔案，處理完移到保存目錄（handle 丟出 errors 的檔名加 failed-），再清理保存目錄。
    handle(f) 回傳是否有新匯入。errors 以外的錯誤（資料庫忙、磁碟滿）直接往上丟，檔案留在放檔目錄下次再試；
    errors 不會擋住後面的檔案，全部處理完才丟出第一個（reraise=False 時不丟）。回傳是否有新匯入"""
    imported, bad = False, None
    for f in files:
        failed = False
        try:
            imported = bool(handle(f)) or imported
        except errors as e:
            failed, bad = True, bad or e
        os.makedirs(archive_dir, exist_ok=True)
        shutil.move(f, os.path.join(archive_dir, name(f, failed)))
    prune_archive(archive_dir, keep, pattern)
    if bad and reraise:
        raise bad
    return imported
