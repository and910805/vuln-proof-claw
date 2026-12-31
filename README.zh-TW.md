<!-- header:start -->
<h1 align="center">vuln-proof-claw</h1>
<!-- header:end -->

<p align="center"><b>自行架設的 Web 與 API 授權資安測試工具：依你訂的範圍檢查目標，每個已驗證的發現都能連回支持它的原始回應。</b></p>

<p align="center"><a href="README.md">English</a> · <a href="#快速開始">快速開始</a> · <a href="docs/README.zh-TW.md">文件</a> · <a href="CHANGELOG.zh-TW.md">變更紀錄</a></p>

<p align="center">
<a href="https://github.com/and910805/vuln-proof-claw/actions/workflows/ci.yml"><img alt="Quality" src="https://github.com/and910805/vuln-proof-claw/actions/workflows/ci.yml/badge.svg?branch=mainer"></a>
<a href="https://github.com/and910805/vuln-proof-claw/actions/workflows/container.yml"><img alt="Container security" src="https://github.com/and910805/vuln-proof-claw/actions/workflows/container.yml/badge.svg?branch=mainer"></a>
<a href="https://github.com/and910805/vuln-proof-claw/releases"><img alt="最新版本" src="https://img.shields.io/github/v/release/and910805/vuln-proof-claw"></a>
<a href="LICENSE"><img alt="授權：MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

![Web 控制台中完成的一次評估：九筆 Evidence、完整性為 valid，以及附有嚴重程度、CWE 與修補建議的 Finding](docs/img/result.zh-TW.png)

輸入一個你有權測試的網址，它會在限定的頁數內讀取該網站，找出缺少安全標頭之類的弱點，並把每份回應存進雜湊鏈，事後若遭更動就查得出來。Web 控制台有英文與繁體中文介面。

> [!IMPORTANT]
> 目前是 alpha 版。只能用在你自己的系統，或已取得明確授權的系統。

## 快速開始

需要 Git 與 Docker Compose v2。

```bash
git clone https://github.com/and910805/vuln-proof-claw.git
cd vuln-proof-claw
docker compose up --build -d
curl --fail http://127.0.0.1:8080/api/v1/health/ready
```

最後一行回傳 JSON 而不是錯誤，就代表服務已就緒。如果失敗，請等幾秒再執行一次。在 Windows PowerShell 請把 `curl` 改成 `curl.exe`。

1. 開啟 <http://127.0.0.1:8080/>，選擇「評估網址」。
2. 輸入網址，勾選已獲授權，再按「開始評估」。
3. 查看結果，下載 JSON、Markdown、HTML 或 SARIF 報告，或下載一份可驗證的 ZIP 報告包。

請輸入主機名稱，不要用 IP 位址。服務在容器裡執行，所以 `localhost` 指的是容器本身，不是你的電腦。API 文件在 <http://127.0.0.1:8080/docs>。

`docker compose down` 會停止服務並保留資料庫。這份 Compose 設定只適合本機：它只監聽 `127.0.0.1`、沒有登入機制、使用預設的資料庫密碼，也允許內部網路的目標。要給其他人使用前，請設定 `POSTGRES_PASSWORD`（要在第一次啟動前設定，已建立的資料庫會沿用舊密碼）、把 `VULN_PROOF_CLAW_ASSESSMENT__ALLOW_PRIVATE_TARGETS` 設為 `false`，並[啟用身分驗證](docs/AUTH_AND_APPROVALS.zh-TW.md)。身分驗證的變數要加到 `compose.yaml` 的 `api` 服務，這份檔案不會從 `.env` 帶入。

<details>
<summary>評估表單的畫面</summary>

![網址評估頁：目標網址、評估模式、授權確認與評估歷史](docs/img/assess.zh-TW.png)

</details>

## 能做什麼

**網址評估。** 沿著同源連結讀取頁面，上限可選 5、15 或 30 頁，檢查明文 HTTP、缺少的安全標頭、版本資訊外洩與 Cookie 屬性。如果找到 OpenAPI 3.x 或 Swagger 2.0 文件，會列出其中的操作，並可呼叫最多十個不需參數的 GET／HEAD 操作。文件宣告需要驗證、不登入卻也能成功呼叫的操作，會列為待確認的 Finding。

**審查 Finding。** 操作人員可以透過 API 把 Finding 標為已驗證、不成立或需要人工審查。要標為已驗證，必須有同一個 Engagement 的完整 Evidence、驗證方法，以及審查者的理由；靠比對得出的結論還要另附對照 Evidence。請見 [Finding 審查](docs/FINDING_REVIEW.zh-TW.md)。

**長時間任務。** 從命令列啟動，可以從應用程式的 JavaScript、HTML 或瀏覽器流量整理出端點。提供測試帳號後，還能比較匿名、一般與高權限使用者得到的回應。回應的差異會成為待人工確認的線索，不會直接變成已驗證的 Finding。

**AI 用戶端。** 本機 MCP 伺服器提供九個工具，讓 Codex、Claude Code 等用戶端執行評估、建立計畫與讀取報告。用戶端不能擴大範圍，也不能批准自己的動作。請把 `PROOFCLAW_API_URL` 設為 `http://127.0.0.1:8080`，步驟見 [MCP 設定](docs/MCP_SETUP.zh-TW.md)。透過 MCP 執行評估時，請指定 `deep`：MCP 伺服器提供的其他 preset（包括預設值）目前會被 API 拒絕。

## 運作方式

```mermaid
flowchart LR
    A["提出動作"] --> B{"在範圍內？"}
    B -- 否 --> X["拒絕"]
    B -- 是 --> C{"風險等級"}
    C -- "自動執行" --> E["有限度的請求"]
    C -- "需要批准" --> D["批准者決定"]
    D -- 批准 --> E
    E --> F["Evidence 紀錄"]
    F --> G["Finding 與報告"]
```

範圍（Scope）會列出允許的主機、網段、連接埠、通訊協定與路徑，拒絕的主機、網段與路徑，以及有效時間。拒絕規則優先，沒列出的一律拒絕。評估時會檢查解析出的位址，連線固定使用該位址，也不會跟隨重新導向。

### 批准等級

| 等級 | 例子 | 預設 |
| --- | --- | --- |
| L0 | 公開頁面、`robots.txt`、被動指紋辨識 | 自動執行 |
| L1 | 目錄列舉、連接埠掃描、主動 API 探測 | 需要批准，除非 Engagement 允許 L1 自動執行 |
| L2 | 弱點掃描、嘗試利用漏洞、密碼測試、檔案上傳 | 需要批准 |
| L3 | 後滲透、權限提升、橫向移動 | 需要批准 |
| L4 | 修改或刪除資料、建立持久化、破壞性操作 | 停用；須開啟 Engagement 設定並取得批准 |

未知的動作類型視為 L2，每個 Engagement 也有等級上限。批准會過期、只能用一次，而且只適用於某個動作、目標與參數的組合。任何批准都不能超出範圍，也不能放行少數一律拒絕的動作，例如停用安全控制。要使用批准功能，必須先啟用 API 身分驗證，並分別設定操作人員與批准者的 token。

這張表說明的是政策，不是內建的攻擊功能，請見[限制](#限制)。

### Evidence 雜湊鏈

每筆紀錄的 SHA-256 digest 涵蓋回應的位元組、擷取資訊，以及上一筆紀錄的 digest。只要更動位元組、欄位或順序，檢查就會失敗，API 也會拒絕產生含有已驗證 Finding 的報告。雜湊鏈沒有簽章：能寫入資料庫的人可以重建整條鏈，或刪掉最新的紀錄而不被發現。完整格式見 [Evidence 雜湊鏈](docs/EVIDENCE_CHAIN.zh-TW.md)。

下載的報告包只有報告與 digest，不含原始回應。安裝[命令列](#命令列)工具後，可以離線檢查：

```bash
vuln-proof-claw verify-bundle engagement-disclosure.zip
```

這會確認檔案與清單相符，而且鏈結沒有中斷。報告包沒有原始回應，所以無法重新計算 Evidence 的 digest，也不能證明報告包是誰產生的。

## 命令列

需要 Python 3.12 以上。在剛才複製的資料夾中執行：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --editable .
.venv/bin/vuln-proof-claw --version
.venv/bin/vuln-proof-claw doctor
```

Windows 請改用 `python -m venv .venv`，並把 `.venv/bin/` 換成 `.venv\Scripts\`。本文其他指令省略了這段路徑，請自行加上，或先啟用虛擬環境。

`doctor` 會檢查設定、API、資料庫，以及是否安裝 Docker，只要缺一項，結束代碼就是 1。如果用 Compose 啟動，資料庫檢查會失敗，因為 Compose 沒有對外開放資料庫。

| 指令 | 用途 |
| --- | --- |
| `doctor` | 檢查本機環境 |
| `verify-bundle` | 離線檢查下載的報告包 |
| `preflight` | 逐一執行 curl、Nmap、Nuclei、ffuf、httpx 與 WPScan，確認回應的是正確的程式 |
| `mission` | 驗證、建立、執行、暫停與停止任務，以及檢查測試帳號的憑證 |

可以先試 `vuln-proof-claw mission validate examples/engagement.yaml`，它會印出這個檔案授權的範圍，不需要資料庫或網路。建立與執行任務需要一個已執行 `python -m alembic upgrade head` 的 PostgreSQL，而 Compose 的資料庫沒有對外開放。新任務會停在 pending，執行 `mission resume` 後才能開始。`mission run` 加上 `--recon` 會探索端點，加上 `--identities` 會比對帳號，其他選項見 `--help`。請見[執行自主任務](docs/AUTONOMOUS_MISSIONS.zh-TW.md)。

`mission hunt` 讓語言模型探索標的，再用另一段獨立的對話檢驗每項主張。它會把標的的回應送到模型供應商，也會產生費用，所以是獨立的指令，並有自己的花費上限。請見[模型驅動的漏洞挖掘](docs/HUNTER.zh-TW.md)。

<details>
<summary>常用設定</summary>

設定都是環境變數，大部分列在 [.env.example](.env.example)。程式本身不會讀取 `.env` 檔。

| 變數 | 用途 | 預設值 |
| --- | --- | --- |
| `VULN_PROOF_CLAW_APP__ENVIRONMENT` | `development`、`test` 或 `production` | `development` |
| `VULN_PROOF_CLAW_API__HOST` | API 位址 | `127.0.0.1` |
| `VULN_PROOF_CLAW_API__PORT` | API 連接埠 | `8080` |
| `VULN_PROOF_CLAW_DATABASE__URL` | PostgreSQL URL | 本機 PostgreSQL |
| `VULN_PROOF_CLAW_LOGGING__FORMAT` | `human` 或 `json` | `human` |
| `VULN_PROOF_CLAW_LOGGING__LEVEL` | 日誌等級 | `INFO` |

請勿提交真實金鑰、客戶憑證或擷取到的目標資料。

</details>

## 審查責任與資料保護

開始審查前，請先記錄授權人、工作範圍、可保存的資料、保留期限與可讀取結果的人員。原始證據應留在有存取控制的環境，公開議題中請移除憑證、個人資料與內部系統資訊。

自動產生的報告仍需人工複核。請分開記錄實際觀察、尚待釐清的疑問與已確認的影響。敏感問題依[安全政策](SECURITY.zh-TW.md)回報。[路線圖](ROADMAP.zh-TW.md)中的規劃項目可能隨進度調整。

## 限制

- **目前不會執行掃描器或漏洞利用程式。** API 可以為 Shell、Python、Nmap、httpx、Nuclei、密碼測試與 PoC 建立計畫並檢查政策，但還沒有元件會執行這些計畫。目錄中的其他工具只有列名。
- **請求由主程式送出。** 隔離的 Worker 容器與 Docker 控制已有程式碼，但尚未接上評估或任務。
- **任務的探測紀錄方式不同。** 端點探索與帳號比對會在稽核紀錄留下摘要，但不會建立需批准的動作，也不會產生 Evidence 紀錄。
- **瀏覽器選項只依主機名稱判斷。** 它送出的每個 HTTP(S) 請求都會檢查範圍，也遵守 Engagement 的速率限制，但不會檢查主機名稱解析後的位址。所有 WebSocket 連線一律拒絕。請見[安全自動化](docs/SAFE_AUTOMATION.zh-TW.md)。
- **控制台只涵蓋評估與專案。** 批准、Evidence 與 Finding 頁面還是空的，請改用 API。
- **雜湊有效不等於漏洞成立。** 它只代表儲存的紀錄彼此一致，結論仍要由人判斷。

後續規劃見 [ROADMAP.zh-TW.md](ROADMAP.zh-TW.md)，其中沒有承諾日期。

## 開發

先啟用虛擬環境，再執行：

```bash
python -m pip install --editable ".[dev]"
python -m ruff check .
python -m mypy
python -m pytest --cov=vuln_proof_claw --cov-report=term-missing
python scripts/check_bilingual_docs.py
```

CI 另外會執行 `pip_audit`、`bandit -r src` 與 Web 控制台測試。需要真實 PostgreSQL 或 Docker 的測試要另外啟用，預設的測試不會連到外部目標。程式架構見 [ARCHITECTURE.zh-TW.md](ARCHITECTURE.zh-TW.md)，前端開發見 [Web 控制台](docs/WEB_UI.zh-TW.md)。

## 貢獻

歡迎回報錯誤，或送出範圍明確的 pull request。請先閱讀[貢獻指南](CONTRIBUTING.zh-TW.md)與[行為準則](CODE_OF_CONDUCT.zh-TW.md)。每份英文文件都要有對應的 `.zh-TW.md`。

專案本身的安全問題請依 [SECURITY.zh-TW.md](SECURITY.zh-TW.md) 私下通報，不要開公開 issue。

## 授權

[MIT](LICENSE)（[中文說明](LICENSE.zh-TW.md)）
