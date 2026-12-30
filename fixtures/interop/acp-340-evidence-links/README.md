# ACP #340: evidence_links

Worked vectors for [ACP SEP #340](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/340): the optional `evidence_links` extension that ties a checkout session and later order events to independently verifiable records by digest.

`evidence.record_digest` is `sha256:` plus the SHA-256 of the **exact carried octets** of the referenced `nachweis/v1` receipt file. That digest is distinct from the `nachweis/v1` record hash, which is SHA-256 over RFC 8785 JCS of `[prevHash, intent, decision, reasons, railRef, createdAt, rest]` ([format §3.2](../../docs/nachweis-format.md)). Re-serializing the same receipt, pretty-printed versus compact JSON, changes `record_digest` and leaves the internal hash and Ed25519 signatures valid.

All keys are throwaway test keys (`TEST KEY` in the file `note`). They are not Prokura production keys. Verification uses public keys only. These files are independent interop material for offline checks.

## Files

| File | Role |
|---|---|
| [`terms-sealed.json`](terms-sealed.json) | Exact UTF-8 octets of the sealed approved terms. `evidence.terms_digest` hashes these bytes. |
| [`receipt-allow.json`](receipt-allow.json) | Signed `nachweis/v1` `allow` for 24.00 USD. Pretty-printed carried octets. |
| [`verify-receipt-allow.json`](verify-receipt-allow.json) | TypeScript `prokura-verify --json` report. `ok` is true. |
| [`receipt-allow-compact.json`](receipt-allow-compact.json) | Compact re-serialization of `receipt-allow.json`. Same internal hash and signatures. Different carried-octet digest. |
| [`verify-receipt-allow-compact.json`](verify-receipt-allow-compact.json) | Matching report: compact receipt still verifies as `nachweis/v1`. |
| [`receipt-deny.json`](receipt-deny.json) | Signed `nachweis/v1` pre-payment `deny`. 80.00 USD exceeds `capPerTx` 50.00 USD (`CAP_PER_TX_EXCEEDED`). No order is created. |
| [`verify-receipt-deny.json`](verify-receipt-deny.json) | Matching report: deny receipt verifies. |
| [`receipt-allow-over-amount.json`](receipt-allow-over-amount.json) | Signed `nachweis/v1` `allow` for 36.00 USD under the 50.00 USD cap. |
| [`verify-receipt-allow-over-amount.json`](verify-receipt-allow-over-amount.json) | Matching report: the over-amount allow receipt verifies as `nachweis/v1`. |
| [`vector-allow-settled.json`](vector-allow-settled.json) | Checkout session and order event carry `evidence.deal_id` and `evidence.record_digest` for `receipt-allow.json`. Settled amount matches the approved 24.00 USD terms. |
| [`verify-allow-settled.json`](verify-allow-settled.json) | Matching report: `recordDigest` `OK`, `nachweis` `OK`, `link` `MATCH`, `settledLine` `MATCH`, `ok` true. |
| [`vector-reserialized-mismatch.json`](vector-reserialized-mismatch.json) | Same pretty-printed `record_digest`, carried octets are the compact receipt. |
| [`verify-reserialized-mismatch.json`](verify-reserialized-mismatch.json) | Failing report: `recordDigest` `FAIL`, `nachweis` `OK`, `link` `MISMATCH`. |
| [`vector-refused-complete.json`](vector-refused-complete.json) | Refused `complete` checkout session. `evidence.deal_id` and `evidence.record_digest` point at `receipt-deny.json`. `order_event` is null. |
| [`verify-refused-complete.json`](verify-refused-complete.json) | Matching report: `order` `ABSENT`, `decision` `deny`, `charged` false, `ok` true. |
| [`vector-tampered-record-digest.json`](vector-tampered-record-digest.json) | `receipt-allow.json` carried unchanged; `evidence.record_digest` rewritten. |
| [`verify-tampered-record-digest.json`](verify-tampered-record-digest.json) | Failing report: `recordDigest` `FAIL`, `nachweis` `OK`. |
| [`vector-settled-amount-mismatch.json`](vector-settled-amount-mismatch.json) | Digests match the carried 36.00 USD allow receipt and the sealed terms. Approved amount is 24.00 USD. |
| [`verify-settled-amount-mismatch.json`](verify-settled-amount-mismatch.json) | Failing report: digests and `nachweis` `OK`, `settledLine` `MISMATCH`, `ok` false. |

Verify offline, pinning the throwaway server key named in the vectors:

```bash
SERVER="$(python3 -c 'import json; print(json.load(open("vector-allow-settled.json"))["server"])')"
prokura-verify receipt-allow.json --server-key "$SERVER" --json
prokura-verify receipt-allow-compact.json --server-key "$SERVER" --json
prokura-verify receipt-deny.json --server-key "$SERVER" --json
prokura-verify vector-allow-settled.json --server-key "$SERVER" --json
prokura-verify vector-reserialized-mismatch.json --server-key "$SERVER" --json
prokura-verify vector-refused-complete.json --server-key "$SERVER" --json
prokura-verify vector-tampered-record-digest.json --server-key "$SERVER" --json
prokura-verify vector-settled-amount-mismatch.json --server-key "$SERVER" --json
```

TypeScript: `npx prokura-verify FILE --server-key "$SERVER" --json`. From a clone: `cd verifier/typescript && npm run verify -- FILE --server-key "$SERVER" --json`.

Recompute a carried-octet digest:

```bash
python3 -c 'import hashlib, pathlib; p=pathlib.Path("receipt-allow.json"); print("sha256:" + hashlib.sha256(p.read_bytes()).hexdigest())'
```

## What this shows

A matching `record_digest` proves the carried receipt octets were not changed. It does not prove the settled amount is the approved amount. The allow/settled vector checks both. The re-serialization vector shows that a verifier hashing canonical JSON, or quoting the `nachweis/v1` record hash, cites a different value from `evidence.record_digest`. The refused `complete` vector keeps a pre-payment `DENY` tied to the deal when no order exists.

`prokura-verify` checks carried-octet digests, `nachweis/v1` hashes and signatures, `deal_id` consistency, and the settled amount against the approved terms. It does not charge, settle, or decide a checkout.
