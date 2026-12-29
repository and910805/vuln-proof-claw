# 安全自動化核心

**繁體中文** | [English](SAFE_AUTOMATION.md)

v0.5.0 提供第一個以 API／MCP 為主的 Planner／Operator／Verifier 工作流。它只建立經審查的
Action 與獨立比較結果；既有 Engagement Scope、風險政策、Approval、Worker 與 Evidence
控制仍是唯一執行依據。

## Browser 與登入隔離

`IsolatedBrowserRunner` 每次執行都建立新的 headless Chromium Process 與 Browser Context。
登入 selector 與 `SecretStr` 憑證只存在記憶體；下載與 Service Worker 會被停用，Context 與 Process
一律在 `finally` 清除。結果只包含最終 URL、標題、狀態碼、Screenshot bytes、觀察到的 Request 與
遭阻擋的 Request URL，不包含登入資料或 Storage State。

瀏覽器發出的每個 HTTP(S) Request 在離開前都會依 Engagement Scope 檢查，包含導覽、子資源、彈出視窗、
Worker，以及導向鏈的每一跳。拒絕的主機與網段、允許與拒絕的路徑、Scheme、連接埠與授權有效時間全部適用。
`mission run --browser` 會傳入 Engagement Scope；直接建立 `BrowserRunRequest` 的程式應傳入 `scope`。
`allowed_hosts` 與 `allowed_ports` 保留給沒有 Engagement 的執行，不能與 `scope` 併用。

Request 會依 Engagement 的每分鐘上限拉開間隔，因此上限較低時，資源多的頁面需要數分鐘。若累計等待
將超過四分鐘，該次造訪會提前結束，並回報到當時為止的觀察結果。若登入流程無法在這段時間內完成，則回報為失敗。

Speculation Rules（預先擷取與預先轉譯）會繞過 Request 攔截，因此瀏覽器啟動時會用 Chromium 的內部開關
將它停用。每次執行都會先用自己的 loopback 頁面確認；若瀏覽器仍會預先載入，就拒絕繼續。

WebSocket 連線無論是否在 Scope 內一律拒絕，因為其流量無法檢查也無法限速。HTTP(S) 採直接連線，
忽略系統 Proxy。WebTransport 會從頁面移除，但 Worker 內仍存在。主機只依名稱判斷：瀏覽器不像
固定 DNS 的 HTTP Transport 那樣檢查解析後的位址。

本機可選執行環境：

```bash
python -m pip install --editable ".[browser]"
python -m playwright install chromium
```

隔離 Worker Image 會安裝 Chromium 與作業系統相依套件。

## 經審查的參數變異

`MutationPlan` 支援 Query、少量經審查 Header allowlist，以及精確 Path value 替換。計畫必須包含
Reviewer 身分與理由、最多八個變異，並產生 canonical SHA-256 digest。內建策略只有空值、整數邊界、
型別錯配與無害 validation marker。Authorization、Cookie、Host、forwarding 等敏感 Header 不可變異。

輸入驗證自動化會拒絕沒有經審查變異的計畫。計畫內容變更就會產生不同 digest，因此不能重用原本的
精確 Approval。

## 安全比較

- CORS：偵測帶 Credentials 的 wildcard origin，以及缺少 `Vary: Origin` 的 credentialed reflection。
- Authentication：比較 anonymous 與 authenticated observation。
- Authorization：比較低權限與高權限 observation。
- 輸入驗證：比較 baseline 與經審查的無害變異，並標記新出現的 Server Error。

結果只有 `pass`、`candidate` 或 `inconclusive`。Candidate 不會自動成為 verified Finding；其 Evidence
與授權假設仍必須經 Verifier 或人工審查。

## Approval Preset

通過驗證的 Approver 可建立 Engagement-scoped Preset，指定 Action type、Target prefix、最高風險與
Approval TTL。Operator 只能將它套用到符合條件的 `pending_approval` Action。每次套用仍建立新的精確
Approval，綁定 Action type、normalized target、parameter digest、risk、期限，且只能執行一次。
Preset 永遠不會擴大 Engagement Scope。

## Planner／Operator／Verifier API

`POST /api/v1/engagements/{id}/automation-plans` 會建立一個 Flow、每個 Check 一個 Task、經 Policy
評估的 Action、適用時的 Mutation digest，以及不可變的 `automation.plan_created` Audit Event。
`POST /api/v1/automation/verify` 執行獨立 deterministic 比較。實際 Target Execution 仍必須通過既有
Action／Approval／Worker 路徑。

本版不提供破壞性 Payload、無限制掃描、任意 Browser Script、跨 Scope Login、自動權限提升，或把
Candidate Finding 自動標示為 verified。
