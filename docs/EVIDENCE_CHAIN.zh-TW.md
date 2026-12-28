# Evidence 雜湊鏈

**繁體中文** | [English](EVIDENCE_CHAIN.md)

每擷取一份回應，就會產生一筆 Evidence 紀錄，內容是原始位元組，加上說明擷取方式的 canonical metadata。同一個 Engagement 的紀錄會串成一條 SHA-256 雜湊鏈，之後只要有位元組、metadata 欄位或順序被更動，就能查出來。

```mermaid
flowchart LR
    RAW["原始回應位元組"] --> DIG
    META["Canonical metadata<br/>NFC、排序鍵、UTC"] --> DIG
    PREV["previous_digest"] --> DIG
    DIG["SHA-256 digest"] --> REC["Evidence 紀錄 N"]
    REC -. "digest 成為下一筆的 previous_digest" .-> NEXT["Evidence 紀錄 N+1"]
```

## Canonical metadata

計算雜湊前，metadata 一律用相同方式序列化：文字採 Unicode NFC，物件的鍵先排序，時間使用含微秒的 UTC，整數限制在 signed 64-bit 範圍，不接受浮點數。沒有時區的時間會被拒絕。

納入雜湊的欄位有 Evidence、Engagement、Action 與 Approval 的識別碼、工具名稱與版本、正規化參數、擷取時間與耗時、Worker 映像、環境、Scope 判定，以及 media type。

## Digest

雜湊的輸入依序為：

1. 帶版本的分隔字串 `vuln-proof-claw:evidence:v1`，後面接一個 0 位元組；
2. 上一筆紀錄的 digest，第一筆則用 32 個 0 位元組；
3. 以 8 個位元組表示的 metadata 長度，接著是 canonical metadata；
4. 以 8 個位元組表示的內容長度，接著是原始位元組。

分隔字串與長度讓 metadata 和內容的界線固定，無法靠特製內容冒充另一筆紀錄。

## 儲存

PostgreSQL 為每筆紀錄存兩列：一列是 metadata（識別碼、工具、digest、previous digest、擷取時間），一列是 payload（Engagement、chain index、canonical metadata、原始位元組、大小）。新增紀錄時會鎖定該 Engagement 的資料列，所以雜湊鏈一次只增加一筆，中間不會有缺號。原始 payload 有大小上限。

報告與 Disclosure Bundle 只有 metadata 和 digest，不含原始 payload。能取得原始 Evidence 的 API 只有一個，必須使用獨立的 evidence-reader token，每次下載也會寫入稽核紀錄。請見 [Evidence 存取與報告匯出](EVIDENCE_ACCESS_AND_REPORT_EXPORTS.zh-TW.md)。

## 驗證

服務會用儲存的 metadata 與原始位元組重新計算每個 digest，檢查順序與鏈結，並回報第一筆失敗的紀錄和原因。

離線的 `verify-bundle` 能檢查的較少，因為 Bundle 裡沒有原始位元組。它會檢查檔案 digest、ZIP 結構，以及 Evidence digest 之間的鏈結，但無法重新計算這些 Evidence digest。請見[可驗證 Disclosure Bundle](DISCLOSURE_BUNDLES.zh-TW.md)。

雜湊鏈沒有簽章。能寫入資料庫的人可以重建整條鏈，或刪掉最新的紀錄，檢查仍會通過。要能發現這種情況，請把紀錄筆數與最新的 digest 另外存一份。

雜湊鏈有效，代表儲存的紀錄彼此一致，不代表漏洞判斷一定正確。請見 [Finding 驗證模型](FINDING_VALIDATION.zh-TW.md)。

程式碼位於 [`src/vuln_proof_claw/evidence/`](../src/vuln_proof_claw/evidence)：`canonical.py`、`hash_chain.py`、`models.py` 與 `persistence.py`。
