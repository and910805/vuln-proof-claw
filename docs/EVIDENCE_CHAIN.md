# Evidence chain

[繁體中文](EVIDENCE_CHAIN.zh-TW.md) | **English**

Each captured response becomes one evidence record: the raw bytes plus canonical metadata that says how they were captured. Records in the same engagement form a SHA-256 hash chain, so a later change to a byte, a metadata field or the order can be detected.

```mermaid
flowchart LR
    RAW["Raw response bytes"] --> DIG
    META["Canonical metadata<br/>NFC, sorted keys, UTC"] --> DIG
    PREV["previous_digest"] --> DIG
    DIG["SHA-256 digest"] --> REC["Evidence record N"]
    REC -. "digest becomes the next previous_digest" .-> NEXT["Evidence record N+1"]
```

## Canonical metadata

Metadata is serialised the same way every time before hashing: Unicode NFC text, sorted object keys, UTC timestamps with microseconds, signed 64-bit integers and no floating-point values. Timestamps without a time zone are rejected.

The digest covers the evidence, engagement, action and approval identifiers, tool name and version, normalised parameters, capture time and duration, worker image, environment, scope decision and media type.

## Digest

The hash input is, in this order:

1. the versioned separator `vuln-proof-claw:evidence:v1` and a zero byte;
2. the previous record's digest, or 32 zero bytes for the first record;
3. the metadata length as 8 bytes, then the canonical metadata;
4. the content length as 8 bytes, then the raw bytes.

The separator and lengths keep the metadata and content unambiguous, so content cannot be arranged to look like a different record.

## Storage

PostgreSQL keeps a metadata row (identifiers, tool, digest, previous digest, capture time) and a payload row (engagement, chain index, canonical metadata, raw bytes, size). An append locks the engagement row, so the chain grows one record at a time without gaps. Raw payloads have a size limit.

Reports and disclosure bundles contain metadata and digests, never raw payloads. One API endpoint returns raw evidence. It requires a separate evidence-reader token and records each download in the audit log. See [Evidence access and report exports](EVIDENCE_ACCESS_AND_REPORT_EXPORTS.md).

## Verification

The service recomputes every digest from the stored metadata and raw bytes, checks the order and links, and reports the first record that fails and why.

The offline `verify-bundle` command has less to work with, because a bundle has no raw bytes. It checks the file digests, the ZIP structure and the links between recorded evidence digests. It cannot recompute those evidence digests. See [Verifiable disclosure bundles](DISCLOSURE_BUNDLES.md).

The chain is not signed. Someone who can write to the database could rebuild the whole chain, or remove the newest records, and it would still verify. To detect that, keep the record count and latest digest somewhere else.

A valid chain shows that the stored records are consistent with each other. It does not show that a vulnerability claim is right; see the [finding validation model](FINDING_VALIDATION.md).

The code is in [`src/vuln_proof_claw/evidence/`](../src/vuln_proof_claw/evidence): `canonical.py`, `hash_chain.py`, `models.py` and `persistence.py`.
