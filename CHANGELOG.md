# 更新說明

更新方式見 README「6. 更新、回復、備份」：解開新版 zip，`sudo bash <解開的目錄>/install.sh`。

## 未發布
程式碼整理（網址、設定、資料庫都不變）：
- `cvetrack` 的版本比對換成和 cvehub 同一份：0.9.11 說 cvetrack 也修好了非 ASCII 數字（「²」「①」）造成的無窮迴圈，其實沒有，這次才真的修正
- 主機清單的保存目錄：匯入失敗的檔案（`failed-`）改成和 OSV／VEX 一樣另外留最新 3 份，不再擠掉 `HOSTS_KEEP_FILES` 份數內正常的主機清單
- `hash-password` 的最短長度跟著帳號密碼的規則（`auth.PASSWORD_MIN`）
- 內部：網頁路由拆到 `cvehub/views/`（Flask Blueprint），背景工作移到 `jobs.py`，`/healthz` 的檢查移到 `health.py`；OSV／VEX／主機清單的放檔目錄處理共用一段；`sync_hosts` 拆成較小的函式；補上指令列帳號指令與排程檢查的測試

## 0.9.14
程式碼審查找到的邏輯錯誤：
- Landscape 主機的 Ubuntu 版本不在 `UBUNTU_RELEASES`（例如 18.04、還沒加進設定的新版本、或版本是空的）時，比對不出任何弱點，看起來像全部修好了，而且沒有任何提示。現在同步時記 log、每一頁上方列出這些主機、`/healthz` 回報 `hosts_release_not_compared`（主機清單匯入本來就會拒絕）。刻意不比對的主機用 `LANDSCAPE_QUERY` 排除
- CVE 頁的主機狀態：同一個套件有好幾筆比對結果時只看最早的一筆，有「待更新」的主機可能沒顯示成待更新；還有未解決（尚無修正）結果的主機可能顯示成「已修正」。現在任何一筆待更新就是待更新，還有未解決的就是尚無修正
- kernel API（bulk 模式）的資料依短名稱對應時，兩台短名稱相同的主機（`web01.a…`、`web01.b…`）會拿到同一筆 kernel 資料，還跑著舊 kernel 的那台被當成已重開機。現在名稱完全相同的優先，同一台有好幾筆時取收集時間最新的；Landscape 有兩台名稱完全相同的電腦、或比對值相同而 kernel API 沒有名稱完全相同的紀錄時，當成沒有這台的資料並在 log 寫明原因。設了 `LANDSCAPE_QUERY` 時不再用名稱不同網域的紀錄（無法確認是不是同一台）。`HOST_MATCH_KEY=ip` 時，Landscape 有好幾台電腦是同一個 IP 就當成沒有資料（之前會拿到同一筆）
- 執行中 kernel 的建議動作：找「已安裝的最新 kernel」時沒有分 flavour，裝了較新的 lowlatency 時會建議「重開機」就好（重開後還是開舊的 generic）。現在只看同 flavour 的
- 受影響主機頁與 CVE 頁的「尚無修正」改成和比對一樣：執行中的 kernel 已知時只算它，其他已安裝、沒在執行的 kernel（舊 ABI、停止支援的 HWE）不算。之前會列出一堆舊 HWE 系列的弱點。輸出報表（Excel）的 HWE 列同樣只留各版本最新的系列與主機上執行中的系列。CVE 頁照樣列出有比對紀錄的套件（換了 kernel 之後舊 kernel 的已修正紀錄看得到），官方狀態表的 kernel 變體和歷年弱點頁一樣看所有已安裝的套件
- 每次同步自動輸出的比對結果（`data/reports/cve-*.csv`／`.json`）從來不刪，主機多時 `/data` 會被塞滿：新設定 `REPORT_KEEP_FILES`（預設 30，每一種留最新 30 份；0＝不刪）。只刪檔名是 `cve-detail-YYYYMMDD-HHMM.csv` 這種格式的，網頁下載的 Excel、自己放進去的檔案不動
- kernel API（bulk 模式）有幾筆資料不是物件、沒有主機欄位，或主機欄位不是文字時，略過那幾筆並記 log，其他主機照常；有資料卻一筆都用不上（多半是 `KERNEL_API_FIELD_HOST` 設錯）時整批失敗，`/healthz` 回報 `kernel_api_error`（之前每台都悄悄變成沒有 kernel 資料）
- kernel API 的主機名稱結尾有點（`web01.example.com.`）時，`HOST_MATCH_KEY=hostname` 對不到：比對值改成不看結尾的點
- summary CSV 依主機分組，不再依主機名稱：兩台名稱完全相同（複製的 VM 沒改名）時不會被合成一行
- `.env.example`：`REPORT_FORMATS` 只支援 csv、json（之前寫了 xlsx，但不會產生）；設了不支援的格式會記 log

## 0.9.13
x86 主機被算成 RISC-V kernel（`linux-riscv`）：
- Ubuntu 的 RISC-V kernel 產生的套件名稱和 x86 的一般 kernel 一樣（例如 `linux-image-6.8.0-60-generic`），OSV 資料沒有寫架構。之前先匯入的對應優先，部分 ABI（24.04 的 6.8.0-47／53／55／60、HWE 6.14／6.17、22.04 的 HWE 6.5／6.8 等）的 x86 主機被算成裝了 `linux-riscv`：CVE 頁多出 `linux-riscv`「尚無修正／受影響」，還有拿 riscv 的修正版本比出來的假「待更新」（例如 `6.8.0-60.63 → 6.8.0-60.63.1`）
- 現在 `linux-riscv*` 的套件名稱裡沒有 `riscv` 字樣的，匯入時不記成 riscv：主機上的同名套件照 `linux`／`linux-hwe-*` 比對，OSV 只有 riscv 列出的 ABI 用同系列推回 `linux`。真正的 RISC-V 主機會照一般 kernel 比對。另外，同一個套件名稱同時屬於 `linux`／`linux-hwe-*` 和其他 kernel 變體時，一律對到前者
- 更新後啟動時，用保存目錄裡的 OSV 檔自動重新匯入一次（資料格式版本 5，約需數分鐘）；保存目錄沒有那份檔案時，畫面會提醒到資料匯入頁重新上傳
- 重新匯入後的第一次同步，之前對錯產生的比對結果直接刪除（log 記錄每台刪了幾筆），不會變成「已修正」；同一個 CVE 也影響 `linux` 的，保留原本的第一次發現時間

程式碼審查後的其他修正：
- image 裡的程式一律讓容器帳號可讀，安裝／更新時 `config/` 讓容器帳號可以進入（不能列出內容）。0.9.12 起複製程式不沿用原本的權限，改由 root 的 umask 決定；主機做過 CIS 強化（umask 027／077）時程式檔變成 600，容器帳號讀不到，安裝時的自動測試失敗、無法啟動；`config/` 是 700 時容器開不到裡面的檔案。自己放進 `config/` 的檔案要讓 UID 10001 讀得到（README 的範例改用 `install`）；其他檔案（`docker-compose.override.yml` 等）維持原本的權限
- 比對時只略過主機資料造成的錯誤（格式不對的版本字串）。資料庫、磁碟或程式的錯誤整次同步算失敗，`/healthz` 回報 `last_sync_failed`；之前一律當成單一主機的問題略過，同步仍算成功，監控看不出來
- Landscape 回傳 0 台時，清單匯入建立、還沒連到 Landscape 的主機也不停用（例如剛從 `HOST_SOURCE=file` 改成 `landscape`）
- 依名稱接續清單匯入的主機、kernel API 沒有它的資料時，清單裡的 kernel 要在 `KERNEL_API_MAX_AGE_HOURS` 內才沿用（和 kernel API 查詢失敗時相同）
- `/healthz` 依最後一次「完成」的同步判斷 `last_sync_failed`／`hosts_not_evaluated`：之前同步執行中這兩項會暫時消失
- `.env.example`：`LANDSCAPE_MAX_DROP_PERCENT` 補上「啟用中 4 台以上才檢查百分比」
- 版本比較的數字段和 dpkg 一樣逐位比較：之前轉成整數，超過 4300 位時出錯。epoch 也逐位比較；超過 2147483647 的 epoch dpkg 判定不合法，cvehub 照樣比較（Ubuntu 的套件不會出現）

## 0.9.12
程式碼審查後的第二批修正：安裝目錄的擁有者與權限、回復時的資料保護。更新時自動套用到已安裝的目錄：
- 安裝目錄、程式、腳本、`docker-compose.yml`、`docker-compose.override.yml` 改歸 root 且其他帳號不能寫入。之前照原樣複製，zip 是一般帳號解開的話，這些檔案（包含之後用 sudo 執行的 `install.sh`、`scripts/upgrade.sh`）會歸那個帳號，它不用 sudo 就能改
- `.env` 一律 600（很早以前手動安裝的可能是 644，裡面有 Landscape 的 secret）
- `data/` 拿掉「其他人」的權限（750）：之前主機上任何帳號都讀得到資料庫（密碼雜湊、稽核紀錄、全部主機的弱點）與報表。**有其他帳號直接讀 `data/reports/`、或放檔到 `data/hosts-inbox/` 的，更新後要改用 sudo，或自己把那個帳號加進有權限的群組**
- 回復（`--rollback`）還原資料庫前，先把目前的資料庫另存到 `backups/<時間>-pre-rollback/`；存不下來就不還原。確認前顯示備份的時間。之前直接覆蓋，選到較舊的備份或後面的步驟失敗時，較新的帳號、例外、稽核紀錄就沒了（拿回來的方法見 README 6.2）
- 回復時資料庫先寫成暫存檔再改名，中斷不會留下寫一半的資料庫
- 回復不再把 `docker-compose.override.yml` 還原成備份時的內容（和 `.env`、`config/` 一樣保留現在的）
- install.sh 的測試與資料庫訊息記錄檔改用隨機檔名（之前是 `/tmp` 下固定的檔名，其他帳號可以預先建立或換成連結）
- 從舊版更新時，安裝目錄裡 data、config、backups 以外的全部項目都改歸 root（不只程式清單裡的；舊版安裝留下的 `.github/`、`requirements-dev.txt` 等也是）
- 回復前另存的資料庫（`-pre-rollback`）和更新的備份分開計算份數，各留最近 5 份：另存的不能拿來 `--rollback`，一起算的話多做幾次回復就會把能用的更新備份擠掉
- 有主機比對失敗、維持上次結果時，`/healthz` 回報 `hosts_not_evaluated`（之前只寫在同步紀錄的訊息欄，同步仍算成功，監控看不出來）

## 0.9.11
程式碼審查後的第一批修正：資料來源異常時弱點被誤標成「已解決」、kernel 套件漏比、同步卡住。更新後第一次同步，下列情況原本漏掉的 kernel 弱點會出現在「新增」裡：
- kernel 資料過期（`stale`）或沒有這台的資料（`missing`）時，沿用上一次可信的執行中 kernel 比對，最多 `KERNEL_KEEP_DAYS` 天（新設定，預設 7，從那份資料的收集時間算；kernel API 回報換了 kernel 時不沿用）。之前會立刻改用「最新安裝的 kernel」，執行中舊 kernel 的弱點被標成已解決。超過天數才改用已安裝的 kernel，照實際結果更新
- 沒有執行中 kernel 資料時判斷「舊 kernel」：只和同系列、同 flavour 的 `linux-image` 比。之前只要裝了 ABI 編號較大的 headers／tools、或別的 flavour（例如 azure 的 tools），唯一的 kernel 就被當成舊的略過
- 已安裝 kernel 的 ABI 名稱沒有出現在 OSV 時，和執行中的 kernel 一樣用同系列推回 source 套件（之前完全不比對）；執行中的 kernel 在 OSV 裡對不到任何套件時（自己編的 kernel 等）改檢查已安裝的 kernel 並在 log 提示，不再整台沒有 kernel 弱點
- Landscape 回傳 0 台，或比啟用中的少超過 `LANDSCAPE_MAX_DROP_PERCENT`（新設定，預設 50，啟用中 4 台以上才檢查）時，同步失敗、不停用主機；真的一次下架很多台時暫時調高再同步
- Landscape 回報某台沒有任何已安裝套件、而上次有：沿用上次的套件清單並在 log 提示，不把這台的弱點全部解決
- 版本字串含「²」「①」這類非 ASCII 數字時版本比對會無窮迴圈，同步卡住且之後每次都被略過：已修正（cvetrack 同）
- 單一主機比對失敗（例如 Landscape 回報格式不對的版本）不再讓整次同步失敗：那台維持上次的結果，同步紀錄的訊息欄列出主機
- 背景同步連不上資料庫時沒有放開鎖，之後的同步都顯示「執行中」直到重啟：已修正
- Ansible 收集主機清單的 playbook 加上 `pipefail`：`dpkg-query` 中途失敗時該主機算失敗，不再送出不完整的套件清單

## 0.9.10
- 放檔目錄（`data/inbox`、`data/vex-inbox`、`data/hosts-inbox`）在 cvehub 啟動時建立：之前只有從網頁上傳過檔案才會出現，全新安裝後照 README 直接把主機清單 CSV 放進 `data/hosts-inbox/` 會找不到目錄。已安裝的更新後重啟就會補上
- 這些目錄請不要自己用 root 建立：容器以 UID 10001 執行，對目錄沒有寫入權就無法把處理完的檔案移到 archive 目錄，同步每次都會失敗。啟動時發現無法寫入會在容器 log 提示。之前已經用 root 建立的，用 `sudo chown -R 10001 /opt/cvehub/data/{inbox,vex-inbox,hosts-inbox}`（路徑換成實際的安裝目錄）改回來

## 0.9.9
同一台主機裝兩套（例如一套放正式資料、一套放測試資料）的修正，做法見 README「同一台裝第二套」：
- 安裝與更新時檢查 Docker 專案名稱：兩套的安裝目錄最後一段相同（`/opt/cvehub` 與 `/srv/cvehub`）時 docker compose 會把兩套當成同一套（重建、停止對方的容器），之前沒有任何提示；現在 install.sh、更新與回復都會停下並說明怎麼處理，不做任何變更
- 每一套各用自己的 image 名稱（`.env` 新設定 `CVEHUB_IMAGE`，install.sh 依安裝目錄決定，例 `/opt/cvehub-test` 是 `cvehub-test:<版本>`）：之前同版本的兩套共用 `cvehub:<版本>`，其中一套重新建置（例如換了基礎 image）或更新失敗還原時，另一套下次重建容器會用到別人的 image。預設目錄 `/opt/cvehub` 的那套名稱不變；0.9.8 以前另外裝的那套更新時自動寫入 `CVEHUB_IMAGE`（第一次更新會用新名稱建 image）。更新前保留的 image（`backups/` 對應的 tag）也各用各的名稱；建置前若發現別套的容器用同一個 image 名稱就停下
- 回復成 0.9.8 以前的版本時，舊版的 image 名稱寫死在 docker-compose.yml，可能和另一套相同：確認前會先提示
- 已知：回復成 0.9.8 之後再用 0.9.8 的腳本更新或清理備份時，非預設那套的保留 image（`cvehub-rollback-<名稱>:…`）不會被自動刪除，用 `sudo docker images | grep rollback` 找出來手動刪
- 網站標示：`.env` 的 `SITE_LABEL`（例：測試）與 `SITE_COLOR`，每一頁（含登入頁）最上方顯示色帶、瀏覽器分頁標題加上標示；install.sh 會問，留空＝和之前一樣
- install.sh 拒絕瀏覽器會拒絕連線的 port（10080、6000、6667 等；Chrome 顯示 `ERR_UNSAFE_PORT`、Firefox 顯示「此網址受到限制」）；只聽 `127.x` 給本機反向代理連時不檢查。已安裝的更新時只提醒
- install.sh、更新時不使用殼層的 `COMPOSE_PROJECT_NAME`、`CVEHUB_IMAGE` 環境變數（要自訂請寫在 `.env`），之後手動執行 docker compose 才會是同一套

## 0.9.8
- 新頁籤「歷年弱點」：Canonical 收錄的全部 CVE（和主機有沒有裝無關），呈現方式參考 ubuntu.com/security/cves。上方依公開年份分頁籤（每個年份標筆數），可用 CVE 編號或描述關鍵字、套件、Ubuntu 版本、等級、整體狀態、只看主機有裝的套件篩選；每個 CVE 顯示等級、公開日期、整體狀態（已修正／部分有修正 x／y／受影響／待評估…）、描述摘要、相關套件與受管主機待更新台數，點進去是原本的 CVE 頁
- Ubuntu 版本與整體狀態的篩選用事先算好的表（OSV／VEX 換了、主機有裝的雲端 kernel 變體改變時在同步時重算，指令列匯入後與啟動時也會檢查，約 20–30 秒；還沒算好時這兩個篩選暫不套用並提示「整理中」）。雲端 kernel 變體只算主機有裝的（同 CVE 頁）；「待更新」台數只算已有修正版本的
- 搜尋或打開的 CVE 不在目前的 OSV／VEX 裡時，說明資料日期、Canonical 的檔案通常比 Ubuntu 官網晚約 1 天以上收錄新 CVE，並附 Ubuntu 官網連結

## 0.9.7
- 自動下載 OSV／VEX（預設關閉）：`.env` 設 `CVE_DATA_DOWNLOAD=on` 後依 `SCHEDULE_CVE_DATA_DOWNLOAD`（預設每 6 小時）檢查 Canonical 的兩份檔案，用 ETag／Last-Modified 詢問，有更新才下載；下載完檢查大小與 xz／tar 格式、放進放檔目錄後自動匯入。檔案日期用 Canonical 的 Last-Modified；內容和已匯入的相同時不重複匯入
- 只用 HTTPS（轉址到 http 也拒絕）；只給下載用的 proxy（`DOWNLOAD_PROXY`）與 CA（`DOWNLOAD_CA_FILE`）、單檔上限 `DOWNLOAD_MAX_MB`、每個檔案的時間上限 `DOWNLOAD_MAX_MINUTES`、剩餘空間不足 1 GB 不下載；同時只有一個下載（網頁排程、按鈕、指令列共用）；上次下載的那份沒有匯入（被清掉、資料庫還原）時重新下載
- 「資料匯入」頁顯示自動下載狀態，管理員可「立即檢查並下載」；指令 `python -m cvehub.cli download`；超過 `DOWNLOAD_ALERT_HOURS` 小時沒有成功檢查時 `/healthz` 回報 `cve_download_failing`
- 放檔目錄裡內容有問題的 OSV／VEX 檔（格式不對、筆數不足、壞掉的壓縮檔）匯入失敗後移到保存目錄、檔名加 `failed-`，繼續處理後面的檔案（之前會一直留在放檔目錄，每次同步都重試、擋住之後的新檔）；資料庫忙、磁碟滿這類錯誤照舊留在放檔目錄下次再試。保存目錄裡的 failed- 檔另外最多留 3 份，不會擠掉正常的保存檔；自動下載的檔案匯入失敗時，下次檢查會重新下載（設定改正或 Canonical 修正後自動恢復）
- 完全離線的主機不受影響（預設關閉，照舊上傳）

## 0.9.6
- 完全離線的主機（沒有 Python 套件來源、也不能 docker pull，只能傳檔案）可以安裝與更新：在能上網的機器執行 `scripts/make-offline.sh` 產生離線安裝包（程式＋Python 套件＋基礎 image，約 50 MB），主機上解開後執行裡面的 `install.sh`；基礎 image 自動 `docker load`，套件從程式目錄的 `wheels/` 安裝，不問套件來源（README「完全離線」）
- 程式目錄新增 `wheels/`：裡面有套件時建置只從這裡安裝（`pip install --no-index`），沒有時和之前一樣用 `PIP_INDEX_URL`

## 0.9.5
- 總覽變快：各等級數量改在資料庫裡彙總到「主機×CVE」再計數，例外規則只讀出被例外的「主機×CVE」扣掉，不再把全部比對結果讀出來逐筆套例外規則。壓測 500 台、約 40 萬筆未解決的比對結果，用瀏覽器從登入到總覽：8.1 → 1.6 秒（同一台 4 核測試機）；數字和之前逐筆算的結果相同（包含同一個 CVE 在不同套件等級不同、例外規則）
- 總覽的數量另外快取：比對結果、主機、例外規則沒有任何改寫時直接用上次算好的（資料庫新增版本號 `data_gen`，由觸發器在改寫時加一），啟動時與網頁裡執行的同步完成後會在背景先算好；比對結果加了一個覆蓋索引（`finding_open_cover`，取代 `finding_open`），升級後第一次啟動時建立（40 萬筆約數秒）。同一份壓測資料（瀏覽器，4 核測試機）：沒有快取時約 1.2 秒，有快取時開總覽、換頁、排序、篩選都在 0.1 秒內
- 總覽的主機清單：可依主機名稱／IP（部分符合）、Ubuntu 版本、只看需重開機篩選；點欄位名稱排序（IP、kernel 依版本數值排序；數量欄位第一次點由大到小），再點一次反向；分頁，每頁 50 或 100 台
- 畫面改用整個視窗寬度（原本最寬 1400px）
- 例外規則的判斷先編譯、每台主機只算一次（明細、受影響主機頁在資料量大時也比較快）

## 0.9.4
- 主機清單匯入改用「段」判斷同名：每一列欄位名稱開始新的一段（一次收集），**同一個主機名稱出現在兩段裡就整份不匯入**（兩台同名，或同一台新舊兩次收集串在一起；之前欄位剛好都相同時會被默默合併）
- 同一段裡才比對主機層級欄位是否一致；收集時間先正規化再比（`…Z` 與 `…+00:00` 視為相同；拿掉標題列串接的新舊檔仍靠收集時間不同擋下）
- IP：有合法的就寫入；沒有 `ip` 欄位、空白或 `N/A` 等佔位字時清掉原本的 IP（0.9.3 會一直保留舊的）；只有格式不對的值時保留原本的並註明
- `collect-hosts.yml` 的 IP 改用 Ansible 實際連進主機的位址（`SSH_CONNECTION`；這個 task 固定不用 become，以免 sudo 清掉它；本機或其他連線方式、或得到 loopback 時用 `hostname -I` 的第一個）。之前用往 1.1.1.1 的路由，有 VPN 或 policy routing 時會抓到 tunnel 的位址；`cvehub_ip` 含不合法字元時輸出「格式不對」，匯入時保留原本的 IP 並註明
- 從主機清單匯入切換到 Landscape 時，Landscape 同步會接續清單匯入建立的同名主機（還沒有 Landscape ID，啟用中或 30 天內出現過的：第一次 Landscape 同步時還沒加入、被停用的，之後加入也接得上；太久沒出現的舊主機不讓同名的新機器接走），並補上 Landscape ID：同一台主機、弱點歷史不會斷掉。之前會另外新增一筆同名主機，舊的那筆被停用（反方向本來就會接續）。名稱依 `HOST_MATCH_KEY` 比對（見下一項）；Landscape 有兩台以上同名的電腦、或有兩台以上啟用中又分不出是哪一台的清單主機時不接續（log 會警告）；設了 `LANDSCAPE_QUERY` 時不依名稱接續（只看得到部分電腦，無法確認名稱唯一；這時舊的清單主機不會被停用，兩筆都維持啟用，log 會警告，請手動停用不要的那筆）；已停用的清單主機，在同步開始時已有啟用中、連到 Landscape 的同名主機時也不接續（依同步開始前的狀態判斷，結果不受 Landscape 回傳順序影響）。接續時 kernel API 查詢失敗，清單裡的 kernel 資料沒有超過 `KERNEL_API_MAX_AGE_HOURS` 才沿用
- **主機名稱依 `HOST_MATCH_KEY` 比對與儲存**（Landscape 同步與主機清單匯入同一套規則）：預設 `shortname` 時只比第一段、不分大小寫，`web01` 和 `web01.example.com` 是同一台（反過來也一樣），兩個不同的完整名稱（`web01.a.example.com`、`web01.b.example.com`）不算同一台；主機名稱只存第一段（`web01.example.com` → `web01`），來源回報的完整名稱另存起來。啟用中的主機有兩台以上第一段相同時（例如 `web01.a…`、`web01.b…`），那幾台顯示完整名稱（依目前啟用中的主機決定，剩一台時改回短名稱；停用的主機一律顯示完整名稱；這時只寫 `web01` 的例外規則不會套用，請寫完整名稱或 `web01.*`）；同一次同步、同一個檔案裡有兩台第一段相同時，只認名稱完全相同的既有主機；名稱本身是 IP 位址時不切。`HOST_MATCH_KEY` 是 `hostname`、`ip` 時照舊：完整名稱相同才是同一台、存完整名稱
  - 升級後第一次同步或匯入，主機名稱會改成短的（同一筆主機，弱點歷史不變），畫面、報表、CSV 匯出的主機名稱跟著改；查 kernel API 仍用來源回報的完整名稱。例外規則與主機篩選同時比對短名稱和完整名稱，寫成 `web01.example.com`、`*.example.com` 的規則照樣套用
  - 主機清單匯入：清單的 `web01.example.com` 會更新已有的 `web01`，不會多一筆；可能是兩台以上啟用中的主機、又沒有名稱完全相同的時整份不匯入，請在清單裡寫完整名稱；同一個檔案裡有兩個名稱是同一台（例如 `web01` 和 `web01.example.com`）也整份不匯入
  - 名稱是 IP 位址、`HOST_MATCH_KEY=shortname` 時，對應 kernel API 不再只取第一段（之前 `10.1.20.5` 會被當成 `10`）
- 紀錄表也依 `HISTORY_KEEP_DAYS` 刪除過期的列（原本只有已解決的比對結果會刪，稽核紀錄、同步紀錄、主機清單／OSV／VEX 匯入紀錄會一直增加）：每次同步成功時和比對結果一起刪。OSV／VEX 只刪失敗的匯入紀錄（成功的紀錄是判斷檔案匯入過了的依據，刪掉的話舊檔再放回放檔目錄會蓋掉較新的資料）；最新一筆匯入（資料匯入頁、`/healthz` 判斷是否失敗）、最近 5 筆同步紀錄（首頁）與最後一次成功的同步紀錄（`/healthz`）一律保留
- 總覽各等級數字與主機頁「匯出 CSV」的連結只列那一台（之前用名稱部分比對，`web01` 會連 `web010` 一起列出）
- 主機清單裡的名稱比既有主機多了結尾的點（`web01.example.com.`、`web01.`）時，保留原本的完整名稱（例外規則、kernel API 對應照舊）
- `collect-hosts.yml`：dual-stack 的 sshd 收 IPv4 連線時，`::ffff:10.0.0.5` 改成 `10.0.0.5`
- 解析變快：同一台主機重複的欄位值只正規化一次、判斷標題列先用便宜的條件篩選（100 萬列 18.0 → 10.1 秒，結果相同）；IP 判斷集中在同一個地方；README 說明改寫

## 0.9.3
- `ansible/collect-hosts.yml` 加上 `ip` 欄位（總覽與主機頁的 IP 原本是空的）：預設填主機對外的主要 IPv4（預設路由的來源位址，查不到時用 `hostname -I` 的第一個），可用 `-e cvehub_ip=…` 指定。用新的 playbook 重新收集、上傳後就會顯示
- 主機清單匯入：檔案中間再出現的標題列改用新的欄位對應（新舊版 playbook、README 手動指令的檔案可以串在一起，欄位順序不同也可以）；`ip` 格式不對時只略過 IP、不影響匯入（主機原本有 IP 的會保留，匯入紀錄與 `cli import-hosts` 會註明）；同一台主機的 IP、Ubuntu 版本、Pro、kernel、收集時間前後不同（寫法不同但意思相同的不算；收集時間原樣比對，不同＝兩次收集的資料），或有的列 IP 合法、有的列格式不對時，視為可能是兩台同名的機器，整份不匯入並提示（每台只報一次、指向設定那個值的列）；串接檔案每一段開頭的 BOM 也認得
- README 的手動收集指令改成和 playbook 相同的 9 個欄位

## 0.9.2
- **修正：用一般瀏覽器登入時一直顯示「表單已過期」（400）**。瀏覽器開登入頁後會自己去要 `/favicon.ico`（開著 F12 時 Chrome 還會要 `/.well-known/…`）；舊版把這些未登入的請求當成「需要登入」，清掉 session 再轉到登入頁，登入頁正在用的 CSRF token 就被換掉了。0.6.0 起就有這個問題（之前的測試用 headless 瀏覽器與 curl，不會發這些請求）
  - 不存在的網址直接回 404，不碰 session、不轉到登入頁；頁面宣告空的圖示，瀏覽器不再要 `/favicon.ico`
  - 從沒登入過的 session 不再被清掉（未登入的請求不送 Set-Cookie）；登入失效時才整個清掉、之後換新的 token
  - 所有頁面加上 `Cache-Control: no-store`（代理或瀏覽器快取的舊登入頁也會造成同樣的錯誤；頁面也含主機與弱點資料）
  - 登入時 token 不對：重新顯示登入頁並換上可用的 token（不驗證密碼），再輸入一次就能登入；HTTP 連線卻設定 Secure cookie 時直接說明要改的設定
  - token 不對的原因寫進容器 log（`docker compose logs | grep CSRF`）：沒收到 cookie／cookie 無法使用／表單與 cookie 不一致（只記容器 log，不寫稽核紀錄：不需要帳號就能觸發）

## 0.9.1
- 網頁的主機 port 改成 `.env` 的 `WEB_HOST_PORT`（安裝時會問、會檢查是否被佔用；可寫 `127.0.0.1:8080`），不用再改 `docker-compose.yml`
- 更新時，舊版 `docker-compose.yml` 手動改過的 port（含指定 IP、長格式）會自動寫進 `.env` 的 `WEB_HOST_PORT`，不會變回 8080；`.env` 已經有 `WEB_HOST_PORT` 時以它為準；ports 有多筆、看不懂時，更新前就停下來請你先設定（不會做任何變更）
- 更新時不使用殼層的 `WEB_HOST_PORT`、`BASE_IMAGE`、`PIP_*`、`BUILD_*` 環境變數，一律以 `.env` 為準
- 修正：同一台主機還有別的網站（例如另一套 cvehub）時，登入一直顯示「表單已過期」。瀏覽器的 cookie 不分 port，同名 cookie 會互相蓋掉；主機 port 不是 8080 時 cookie 名稱改成 `cvehub_session_<port>`，也可以用 `WEB_COOKIE_NAME` 自訂（用 `docker-compose.override.yml` 改 port 時請設這個；換名稱後要重新登入一次）

## 0.9.0
- 新增主機清單匯入（`HOST_SOURCE=file`）：不接 Landscape，改用 CSV 提供主機、Ubuntu 版本、已安裝套件（選填 Pro、執行中 kernel）；網頁上傳、放檔目錄、`cvehub.cli import-hosts` 三種方式（README 3.1）
- 附 `ansible/collect-hosts.yml`：唯讀收集各主機的套件與 kernel，合併成一個 CSV
- 新增 `install.sh`：一支腳本處理安裝與更新（全新安裝會問幾個問題、寫 .env、建 image、跑測試、建管理員、啟動；已安裝則交給 `scripts/upgrade.sh`）
- 文件重寫：README 改成「安裝 → 開始使用 → 主機清單 → 日常維護 → 更新」，其他放附錄；`MAINTENANCE.md` 併入 README
- `.env.example` 重新排列：安裝時填的放最上面；新安裝預設 `HOST_SOURCE=file`、不接 kernel API
- OSV／VEX 匯入期間（單一交易，約數分鐘）上傳檔案不再回 500：稽核紀錄寫不進資料庫時改記在容器 log
- install.sh：安裝中途失敗後重跑會沿用 `.env` 接著做（`.install-incomplete` 標記，成功啟動後才刪；`.env` 全部寫完才改名，不會留下寫一半的設定）；從安裝目錄重跑更新時只打包程式（不含資料庫、`.env`），暫存檔用完刪除；`.env` 的值含 `$`、`#`、空白時自動加引號
- 主機清單：每個版本匯入時就檢查能否比較；任何錯誤都記成失敗並移出放檔目錄（檔名加 `failed-`），不會卡住之後的同步；還沒有 OSV 時上傳的清單也會先匯入；`cli import-hosts` 把檔案放進放檔目錄、照先後順序處理並回報這個檔案的結果（比對失敗時結束代碼非 0）
- 上傳的檔案先寫成 `.part` 再改名，同步途中不會讀到寫一半的檔案
- 執行中 kernel 的推算改為 Landscape 與清單匯入共用（`kernel.infer_running`）
- `collect-hosts.yml` 改成單一 play（可用 `--limit`）、連不上的主機略過並列出、暫存目錄一定刪除、預設輸出到家目錄
- 已安裝的 `.env` 沒有 `HOST_SOURCE` 時仍是 `landscape`，原有部署不受影響；資料庫自動新增 `host_import` 表

## 0.8.1（code review 修正）
- 主管摘要：期末後才釋出修正的 CVE 仍算「期末時尚未修正」，但不再列進「風險接受／持續追蹤」，改列「期末後才釋出修正（現在已可更新）」；數字卡與結論句另外標出數量
- 主管摘要：只有 Ubuntu Pro（ESM）才有的修正，從「一般套件更新（apt upgrade）」分開，列為「需要 Ubuntu Pro（ESM）的套件更新」；kernel 的修補版本只有 Pro 才有時，在要做的事、kernel 表、Excel 與說明句都標「（需要 Ubuntu Pro）」；同系列有部分 CVE 的修正來自 Pro 時，說明句另外註明
- 靠 Pro 修正時，修正版本與 USN 編號／日期改成同一個 USN 的：版本、USN、日期、是否來自 Pro 都取自同一個 USN（描述期末時是哪個修正）；20.04 由一般套件庫修正的不再標成 Pro
- 只選 critical 時，數字卡與 Excel 的標籤跟著顯示 critical（原本固定寫 critical＋high）
- 上一期的比較結果快取（換頁、排序、匯出不再每次重算上一期）；日期只接受 YYYY-MM-DD、限 2000～2100 年（太早的日期原本會 500；20261231 這種寫法原本會讓區間比較出錯）
- 登入失敗仍回同一句話，但稽核紀錄記下真正原因（密碼錯誤第幾次、何時鎖定、鎖定中仍在嘗試、帳號不存在或已停用）
- 更新腳本：備份程式時失敗或被中斷，會清掉做到一半的備份（code.tgz 先寫 .part 再改名），不會留下被截斷的備份給回復用

## 0.8.0
- 輸出報表最上方新增「主管摘要」（網頁與 Excel 第一頁）：一句話結論、數字卡（critical＋high：適用＝已有修正＋尚未修正＋不受影響）、版本 × 等級矩陣（尚未解決／適用，和上一期比較 ▲▼）、要做的事（每個版本的 kernel 升級版本、一般套件更新、官方未修正追蹤）
- 統計改成「版本 → 等級 → kernel／其他套件」，分母是「適用此版本」（扣掉版本無此套件與官方無紀錄）；原本的完整狀態細分移到「狀態明細」（網頁可展開、Excel 一頁）
- 上一期：區間是整季就比上一季，否則比前一段等長區間

## 0.7.1（code review 修正）
**升級注意**
- OSV 資料格式再更新一次（沒有日期的 USN 不再蓋掉有日期的）：更新後約 30 分鐘內自動重新匯入一次（約 5 分鐘），完成前畫面會提醒，期間產生的報表修正日期可能不完整。

- 20.04 的修正日期同時查一般套件庫與 Pro 的 USN（ESM 之前修正的不會再變成「日期不明」）；USN 沒有日期的列為「日期不明」，不再當成期末前已修正
- 未登入的 POST（例如上傳）不再先解析內容；登入表單限制大小
- 登入失敗一律回同一句話，不透露帳號是否存在或被鎖定
- 更新腳本：回復時優先使用本機既有的 image（不必連 Nexus）；換程式途中失敗會自動還原；`.env` 的 `BASE_IMAGE` 支援引號、註解、Windows 換行；`backups/` 不再送進 docker build
- 網頁加上「期末後修正」「已修正（日期不明）」的顏色

## 0.7.0
**升級注意**
- OSV 資料格式更新（加入 USN 修正日期）：更新後約 30 分鐘內會自動用保存的 OSV 檔重新匯入一次（約 5 分鐘），也可以按「立即同步」。完成前畫面上會提醒，輸出報表的修正日期暫時不完整。

**變更**
- 輸出報表的「已修正」改以**報表期末日**判斷：修正它的 USN 在期末前發布才算已修正；期末之後才發布的列為「期末後修正（日期）」，沒有 USN 的列為「已修正（日期不明）」。同一個區間任何時候產生，結果都一樣。
- 新增「Kernel 修補版本（截至期末）」：每個 Ubuntu 版本 × kernel 系列，期末前已修正的 kernel CVE 要升級到哪個版本（取最高的修正版本，附 CVE、USN、發布日），以及期末仍未修正、日期不明的數量；附可直接貼進風險評鑑單的文字。Excel 新增「Kernel 修補版本」「Kernel 明細」兩頁。

## 0.6.1
**升級注意**
- 建置設定移到 `.env` 最上面的「0. 建置」：`BASE_IMAGE`、`PIP_INDEX_URL`、`PIP_TRUSTED_HOST`、`BUILD_HTTP_PROXY` 等。原本用環境變數帶 `PIP_INDEX_URL` 的，請改寫進 `.env`。
- 主機不能 `docker pull` 時，基礎 image 要先 `docker load` 進來（README 步驟 3）；更新腳本會先檢查，沒有就停下、不改任何東西。

## 0.6.0
**升級注意**
- 登入改成網頁登入頁＋多帳號。第一次啟動時，`.env` 原本的 `WEB_AUTH_USER`／`WEB_AUTH_PASSWORD_HASH` 會自動轉成第一個「管理」帳號，**原本的帳號密碼照樣可以登入**。
- 腳本呼叫 `/api/*` 仍用 Basic Auth（任何啟用中的帳號）；網頁不再接受 Basic Auth。
- 放在 HTTPS 反向代理後面時，`.env` 加 `WEB_COOKIE_SECURE=true`。

**新功能**
- 帳號分「檢視」（看所有頁面、下載報表）與「管理」（上傳資料、例外、立即同步、帳號管理）
- 帳號管理頁（新增、重設密碼、變更角色、停用）、我的帳號（變更密碼）、稽核紀錄（登入、帳號變更、上傳、例外、同步）
- 連續輸錯 5 次鎖 15 分鐘；閒置 60 分鐘自動登出（`WEB_SESSION_IDLE_MINUTES`）；改密碼／改角色／停用後舊的登入立即失效
- 指令列：`user-add`、`user-passwd`、`user-role`、`user-disable`、`user-enable`、`user-list`
- 更新腳本 `scripts/upgrade.sh`：備份、換程式、測試、啟動、健康檢查；失敗自動還原，也可以 `--rollback`

## 0.5.1
- 狀態改繁體中文；「季報表」改名「輸出報表」；受影響主機每格只列 3 台；明細換頁
- 安全修正：Landscape 錯誤訊息遮掉 access key、kernel API 分頁只跟同一台主機、CSV／Excel 公式注入

## 0.5.0
- 匯入 Canonical VEX（官方處理狀態），輸出報表與受影響主機頁
