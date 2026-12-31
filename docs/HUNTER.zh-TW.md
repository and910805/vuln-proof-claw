# 模型驅動的漏洞挖掘

**繁體中文** | [English](HUNTER.md)

`mission hunt` 讓語言模型探索已授權的標的，再由另一段獨立的對話逐一檢驗前者提出的每項主張。模型決定要看哪裡，但不決定什麼可以做。它提出的每個請求，都和本專案其他行動一樣，要經過範圍、政策、批准、預算與 Evidence 的處理。

> [!IMPORTANT]
> 標的的回應會送到模型供應商。通過檢核的身分證字號與信用卡號會先遮罩，其他個人資料不會。請先確認你和標的所有人的約定允許這樣做。

## 執行

需要一個狀態為 `running` 的任務（見[執行自主任務](AUTONOMOUS_MISSIONS.zh-TW.md)），以及 Anthropic SDK 找得到的登入或 API 金鑰。本專案不會讀取、記錄或儲存金鑰。

```bash
python -m pip install --editable ".[ai]"
ant auth login   # 或設定 ANTHROPIC_API_KEY，ant CLI：https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
vuln-proof-claw mission hunt MISSION_ID --entry https://app.example.com/ --max-cost-usd 5
```

| 選項 | 用途 | 預設值 |
| --- | --- | --- |
| `--entry` | 開始挖掘的網址 | 必填 |
| `--preset` | 攻擊型請求與 `POST` 使用的批准預設 | 無，這類請求會被拒絕 |
| `--identities` | 用來登入的測試帳號檔 | 無，所有請求都不登入 |
| `--model` | 負責挖掘的模型 | `claude-opus-5-6` |
| `--verifier-model` | 負責檢驗主張的模型 | 與 `--model` 相同 |
| `--max-cost-usd` | 整次挖掘的花費上限（美元） | `5.0` |
| `--max-turns` | 停止前的回合數 | `80` |
| `--no-fallback` | 所選模型拒答時，不讓供應商改用其他模型回答 | 允許改用 |
| `--insecure-tls` | 不驗證標的的憑證 | 關閉 |
| `--json` | 輸出 `hunt-v1` 報告 | 關閉 |

預設模型要求供應商端保留資料 30 天。採用零資料保留的組織請改用 `--model claude-opus-5-5`。

## 模型可以送出什麼

可以送 `GET`、`HEAD` 與 `POST`，`POST` 可帶 16 KiB 以內的 JSON 或表單內容。模型不能自訂 cookie 或標頭，也沒有 `PUT`、`PATCH`、`DELETE` 可用。送不出去的，模型會記成 Lead。

請求的類別由程式依內容判定，不採用模型自己的說法。

| 請求 | 處理方式 |
| --- | --- |
| 一般的路徑與參數 | `active_api_probe`（L1），Engagement 允許自動執行 L1 時送出 |
| 其他內容，例如引號、標記、`..`、網址、IP 位址、SQL 關鍵字或會改變狀態的動詞 | `exploit_attempt`（L2），`--preset` 涵蓋時才送出 |
| 沒有被下列規則拒絕的 `POST` | `api_post_request`（L2），`--preset` 列有這個類型時才送出 |
| 路徑、參數或內容欄位含有破壞性動詞，包含百分比編碼與 JSON 跳脫寫法 | 一律不送 |
| 送往登入路徑的 `POST`、含有密碼或一次性驗證碼欄位的 `POST`、GraphQL mutation、改寫請求方法的參數，以及無法解析的內容 | 一律不送 |

> [!WARNING]
> 即使內容看不出來，`POST` 仍可能改變資料，例如 `POST /api/orders` 可能就是新增訂單。上述檢查只能攔下看得出來的部分。請把批准預設限制在多一筆資料也沒關係的路徑；如果出錯會有影響，請另外在標的前方擋下刪除類請求。

批准預設要由 [Approver 事先建立](AUTH_AND_APPROVALS.zh-TW.md)，並訂明適用的動作類型、目標前綴與最高風險。只列 `exploit_attempt` 的批准預設不涵蓋 `POST`。每次使用都會產生一筆只適用於單一請求的批准。批准預設不能超過 Engagement 本身的最高風險，因此要送攻擊型請求，Engagement 必須是 L2 以上。

每次呼叫模型與每次送出請求之前，都會檢查緊急停止開關與任務期限。

## 用登入身分測試

加上 `--identities`，就能測試一個帳號能不能碰到另一個帳號的資料。檔案格式與 `mission run` 使用的相同：

```yaml
base_url: https://app.example.com
login:
  path: /api/login
  body: '{"email": "{username}", "password": "{password}"}'
  session_cookies: [session]
identities:
  - name: alice
    credentials: {username: "${ALICE_USER}", password: "${ALICE_PASSWORD}"}
    owns: ["/api/orders/1001"]
  - name: bob
    credentials: {username: "${BOB_USER}", password: "${BOB_PASSWORD}"}
    owns: ["/api/orders/1002"]
```

- **帳密不會進入對話。** 模型只看得到帳號的名稱、角色，以及它擁有什麼。密碼、cookie 與 token 在請求送出時才加上，並在回應儲存或顯示之前遮罩。少於六個字元的值不會遮罩，因為會誤遮一般文字。標的在回應內容中新發的 token，如果格式無法辨識，也不會遮罩。
- **所有帳號都要先登入成功，挖掘才會開始。** 只要有一個無法登入，就不會開始，也不會呼叫模型。登入失敗後不會重試，以免帳號被鎖定。
- **session 過期不會被當成權限控管。** 遇到 401 或被導向登入頁時，系統會重新登入，再重送一次讀取請求。如果仍被拒絕，才是真的沒有權限。`POST` 不會自動重送。如果標的在 session 過期時回應 403，系統無法辨識。
- **session 只會送到 `base_url` 的來源**，即使範圍允許其他主機也一樣。
- 登入會計入請求預算，並以 `hunt.identity_login` 寫入稽核紀錄。

驗證者必須使用主張所指的帳號。用其他帳號得出的判定會被退回。

這類請求的 Evidence 使用 `http-v2` 格式，多了內容、內容類型與帳號名稱。一般讀取仍使用 `http-v1`。

## 主張如何成為 Finding

1. **由程式檢查主張。** 引用的回應必須是本次擷取的。引述的證據必須逐字出現在攻擊回應中，而且不能出現在對照回應中。兩個請求必須是同一個端點與同一種方法，只能有查詢字串、內容、帳號或一段路徑不同。高風險與重大風險的主張一定要有對照。
2. **由驗證者檢驗。** 驗證者只知道主張的內容與位置，看不到挖掘者的推理，而且必須自己送出請求。判定若引用其他來源或其他端點，就不會被接受。
3. **由人決定。** 系統不會自動把任何項目標成 `verified`。

| 判定 | Finding 狀態 |
| --- | --- |
| 成立 | `pending_verification` |
| 不成立 | `rejected` |
| 證據不足，或驗證者沒有做出判定 | `needs_manual_review` |

驗證者寫的理由只是模型的說法。請以 Evidence ID 為準，不要把它對過程的描述當成事實。

## 如何解讀結果

中途停止的挖掘與沒有問題的標的，都會得到空白清單，所以報告一定會寫明結果。只有 `finished` 代表挖掘完整結束。其他結果有 `refused`、`cost_exhausted`、`tokens_exhausted`、`max_turns`、`output_truncated`、`schema_failed`、`ended_without_finish`、`unexpected_stop`、`api_error`、`halted` 與 `no_requests`。

| 結束代碼 | 意義 |
| --- | --- |
| 0 | 挖掘完成，每項主張都檢驗過 |
| 1 | 挖掘沒有開始 |
| 3 | 挖掘或驗證中途停止，或有帳號無法再登入 |

## 花費

- 對話內容只增加、不改寫，所以供應商的提示快取可以涵蓋先前的回合。報告中的 `cache_read_tokens` 可以看出是否生效。
- 挖掘者最多使用上限的 60%，其餘保留給驗證。
- 每次呼叫前，會以完全沒有快取的價格估算，因此挖掘會在略低於上限時停止。供應商改用其他模型時會計算兩次費用，可能因這一次呼叫而超過上限。
- 任務的 `llm_tokens_per_day` 同樣適用，計算新的輸入與輸出，不含快取讀取。
- 沒有已知價格的模型會以較高的估價計算，報告也會註明。

## 限制

- 只在一個標的上量測過：DynAST-Bench 的 Next.js 應用程式，有 40 個列在答案檔的弱點，使用 `claude-opus-5-6` 與兩個一般帳號，結果見下表。一個應用程式無法代表其他系統，兩次執行也不足以比較設定的好壞。自動化測試用的是照劇本回應的模型，能證明控管有效，但不能說明模型找得到多少漏洞。
- 可能留下無法還原的變更。第二次執行時，它為了證明權限提升，把測試帳號改成管理員，而且無法改回。如果系統不能接受這種情況，preset 就不要列入 `api_post_request`。它自稱留下的資料寫在 JSON 報告的 `hunter_statement`。
- 不能設定請求標頭、送出 `PATCH` 或同時送出多個請求，因此需要這些條件的弱點只會記錄成線索。
- 檢查只能證明主張有回應支持，不能證明嚴重程度正確。
- 個人資料的遮罩只涵蓋兩種識別碼，而且只在以一般格式書寫時有效。
- 如果應用程式要求在標頭帶防偽 token，就無法對它送 `POST`。放在表單欄位的 token 可以使用。
- 沒有瀏覽器，因此頁面中的程式碼只會讀取，不會執行。

| 2026-12-31 執行 | 結果 | 成立的主張 | 答案檔 40 個中找到 | 請求數 | 花費 |
| --- | --- | --- | --- | --- | --- |
| 上限 5 美元 | `cost_exhausted` | 16 / 16 | 14 | 253 | 3.57 美元 |
| 上限 500 美元 | `finished` | 18 / 18 | 15 | 259 | 4.54 美元 |

每個成立的主張都另外用獨立的程式重現過。不在 40 個之內的主張也是真的，只是答案檔沒有列出。提高上限的差別不大，剩下的弱點大多需要瀏覽器、自訂標頭或 `PATCH`。
