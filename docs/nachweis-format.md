# Nachweis format (v1)

This is the specification of the evidence Prokura writes: evidence records, the `nachweis/v1` export, our server keys, the Merkle trees over each day of evidence, and the signed roots and checkpoints we publish. The verifiers in [`verifier/`](../verifier) implement every rule on this page, and the section numbers (§n) in their source refer to it.

Our gate writes one evidence record for every decision and every event that follows from it. Records are hash-chained, each one is signed with our server key, and a Nachweis export bundles the records of one decision (or one mandate) with the credential they were made under. Anyone can check all of it offline.

## 1. Conventions

| Term | Meaning |
|---|---|
| `JCS(x)` | RFC 8785 JSON Canonicalization Scheme of `x`, as UTF-8 bytes. Numbers follow RFC 8785 §3.2.2.3. Amounts are decimal strings, so they never go through number formatting. |
| `SHA-256(x)` | SHA-256 of bytes `x`. Record hashes, roots and audit paths are written as 64 lower-case hex characters. |
| `sig` | Ed25519 (RFC 8032) signature, written as **base64url with `=` padding** (RFC 4648 §5): 86 characters followed by `==`. |
| key | `did:key` with a base58btc multibase Ed25519 public key: `did:key:z6Mk…`, multicodec prefix `0xed 0x01` followed by the 32-byte key. |
| time | ISO 8601 with an offset, written by us in UTC with milliseconds (`2026-11-25T10:31:07.123Z`). |

Verifiers should accept unpadded base64url as well, since the signature bytes are the same either way.

## 2. Evidence record

```jsonc
{
  "id": "01M8C9B5F57A16FPSDZP8G8M31",   // ULID
  "prevHash": "<64 hex>",               // hash of the previous record in the global chain
  "hash": "<64 hex>",                   // §3.2
  "kind": "pay",                        // check | pay | approval | rejection | execution | rail_status | revocation | delegation | expiry
  "refId": null,                        // the record this one follows from (a decision, or a mandate event), else null
  "mandateId": "01M8C99TD64W7PVCKF0X97TESV",
  "agentId": "did:key:z6Mk…",           // null for events without an agent
  "principalId": "did:web:…",           // the credential issuer
  "intent": { … },                      // §2.1, null for records without an intent
  "intentHash": "sha256:<64 hex>",      // §3.4, null when intent is null
  "decision": "allow",                  // allow | step_up | deny, null for events
  "reasons": ["OK"],                    // closed list, see reason-codes.md
  "stepUp": null,                       // passkey assertion for approval and rejection records
  "gateState": { … },                   // §2.2, the gate's inputs besides credential and intent
  "rail": "mollie",
  "railRef": null,                      // the rail's reference once a payment executed
  "railStatus": null,
  "amount": "12.00",                    // decimal string, two fraction digits
  "currency": "EUR",
  "payee": { "type": "domain", "value": "shop.example" },
  "createdAt": "2026-11-25T10:31:07.123Z", // when this record was written, operator clock (§2.4)
  "signature": "<sig>",                 // §3.5
  "v": 2,                               // hash version, absent on version 1 records
  "mandateSeq": 3,                      // v2: position among this mandate's records, from 1
  "mandatePrevHash": "<64 hex>",        // v2: hash of this mandate's previous record, 64 zeros for the first
  "agentName": "my-agent"               // v2: self-declared by the agent, never verified, may be null
}
```

Every field up to `signature` is always present; an empty value is `null` (`reasons` is `[]`). The fields in §2.4 are optional. A record that does not carry them omits the keys.

### 2.1 Intent

The payment intent as the agent signed it:

| Field | Rule |
|---|---|
| `mandateId` | the mandate the agent pays under |
| `agentId` | the agent's `did:key` |
| `amount` | decimal string with exactly two fraction digits, `^(0\|[1-9]\d{0,15})\.\d{2}$` |
| `currency` | ISO 4217 code or a stablecoin ticker such as `USDC`, `^[A-Z]{3,5}$` |
| `payee` | §2.3 |
| `purpose` | a purpose code the mandate lists |
| `reference` | object, `{}` when empty: optional `po`, `invoiceHash` (`sha256:<64 hex>`), `description` (≤ 255), `item` (≤ 64), `resource` (the paid URL for x402) |
| `rail` | the rail that would execute the payment, e.g. `mollie`, `x402` |
| `protocol` | the protocol the intent came in on: `mcp`, `ap2`, `tap` or `acp` |
| `mcc` | optional four-digit merchant category code |
| `nonce` | `^[A-Za-z0-9_-]{16,64}$`, unique per agent |
| `createdAt` | must be within five minutes of the gate's clock. The agent's time on the intent, not the record's `createdAt` (§2.4) |
| `agentSignature` | §3.6 |

### 2.2 Gate state

`gateState` records everything the gate saw besides the credential and the intent, so a decision can be re-run later: `now`, `spentThisPeriod` (decimal string), `seenInvoiceHashes` and `seenNonces` (only the values relevant to this intent), `revocationBit`, `credentialProofValid` and `stepUpApproved`.

### 2.3 Payee

A payee is one of two types:

| `type` | `value` | Matches a mandate entry when |
|---|---|---|
| `iban` | IBAN without spaces, `^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$` | it is the same IBAN |
| `domain` | lower-case domain name | it is the entry's domain or a subdomain of it |

Both carry an optional display `name`. Payments over x402 use the `domain` type: the payee is the domain of the paid resource, and the resource URL goes into `reference.resource` (see [`integrations/x402`](../integrations/x402/README.md)). There is no wallet-address payee type in v1.

### 2.4 Revocation receipt and status at submission

The decision record is unchanged. It shows what the gate recorded when it evaluated. Submission of the instruction to the rail can be later, and a revocation can arrive in between. These fields record that gap. They are optional. Omitting them leaves a record that already verifies as v1. When a key is present it is part of the hash (§3.2), so it is covered by the server signature.

This format does not define a maximum interval between an `allow` and `statusAtSubmission.readAt`, and the verifiers do not check one.

`createdAt` on a record is the time that record was written, on the recorder's clock. That is the operator clock: the same clock as `receivedAt` when `receivedAtClock` is `"operator"` (a missing key means the same) and the same clock as `statusAtSubmission.readAt`. It is not the issuer's clock, and it is not the agent's `intent.createdAt` (§2.1). On a revocation, `receivedAt` is at or before that record's `createdAt`. An execution's `createdAt` is when the execution record was written, after the rail call, so it is normally at or after `readAt`. The verifiers do not compare an execution's `createdAt` with `readAt`.

On a `revocation` record:

| Field | Rule |
|---|---|
| `requestedBy` | Non-empty string, at most 512 characters, no character below U+0020. The party that requested the revocation. A DID in the same form as `principalId` or `agentId`, when that party has one. |
| `receivedAt` | When the operator received the revocation. Not `createdAt`: `createdAt` is when this record was written, on the same operator clock. ISO 8601 with an offset, `YYYY-MM-DDTHH:MM:SS` with an optional fraction of one to three digits, and `Z` or `±HH:MM`. When both this and `createdAt` are in that form, `receivedAt` is at or before `createdAt`. |
| `receivedAtClock` | Whose clock `receivedAt` uses. The only value in v1 is `"operator"`: the clock of the operator that records the Nachweis and has to enforce the revocation (the recorder). Writers set it. A missing key means `"operator"`. Any other value is not well-formed. |
| `revocationSeq` | Integer from 1 to 2⁵³−1 inclusive, not a boolean. The operator's sequence number for this revocation on this `mandateId`. Two revocation records in one export with the same `mandateId` and the same `revocationSeq` are not well-formed. The numbers need not be contiguous: an export is a slice. |

On an `execution` record, `statusAtSubmission` is an object, or it is absent. It is the revocation state the operator read when it submitted the instruction to the rail, and the time of that read:

| Field | Rule |
|---|---|
| `readAt` | When that read happened, on the operator's clock. The same time form as `receivedAt`. This is the same clock as a revocation's `receivedAt` when `receivedAtClock` is `operator`, and the same clock as the record's `createdAt`. |
| `revocationSeq` | Integer from 0 to 2⁵³−1 inclusive, not a boolean. The sequence of the last revocation applied for this `mandateId` at that read. `0` means none. |

Both keys are required when the object is present. Further keys are hashed with the object; this specification gives meaning only to `readAt` and `revocationSeq`.

```jsonc
{
  "kind": "revocation",
  "requestedBy": "did:web:example.org",
  "receivedAt": "2026-04-01T10:00:02.000Z",
  "receivedAtClock": "operator",
  "revocationSeq": 1,
  "createdAt": "2026-04-01T10:00:02.500Z"
}
```

```jsonc
{
  "kind": "execution",
  "refId": "01M…",
  "statusAtSubmission": { "readAt": "2026-04-01T10:00:04.000Z", "revocationSeq": 0 }
}
```

## 3. Verification rules

### 3.1 Genesis

The first record of the global chain has `prevHash` = 64 zeros. The first record of each mandate (v2) has `mandateSeq` = 1 and `mandatePrevHash` = 64 zeros.

### 3.2 Record hash

```text
hash = hex(SHA-256(JCS([prevHash, intent, decision, reasons, railRef, createdAt, rest])))
```

`rest` is an object with exactly these keys: `id, kind, refId, mandateId, agentId, principalId, intentHash, stepUp, gateState, rail, railStatus, amount, currency, payee`. For a record with `v: 2`, `rest` also contains `v: 2`, `mandateSeq`, `mandatePrevHash` and `agentName` (`null` when absent). A record without `v` is hashed without those four keys, so records written before version 2 still verify. When a record carries any of `requestedBy`, `receivedAt`, `receivedAtClock`, `revocationSeq` or `statusAtSubmission` (§2.4), `rest` contains those keys too, including when the value is `null`. A key that is absent is left out, so records written before §2.4 still hash the same. JCS sorts the keys, so their order above does not matter.

### 3.3 Chain links

- **Global chain:** each record's `prevHash` is the `hash` of the record before it in our ledger. An export holds a slice of that chain, so its first record usually links to a record outside the file; verifiers report that as `EXTERNAL`, not as a failure. A later record whose `prevHash` is not the hash of any record in the file is `GAP` when its mandate link is intact (it matches the previous record of the same mandate in the file, or the record is that mandate's first), and `FAIL` when the mandate link is not intact. A `prevHash` that equals the hash of a record in the file, but not the preceding record in the file, is `FAIL`.
- **Mandate chain (v2):** within one mandate, `mandatePrevHash` is the `hash` of that mandate's previous record and `mandateSeq` goes up by one.

### 3.4 Intent hash

```text
intentHash = "sha256:" + hex(SHA-256(JCS(intent)))
```

over the whole intent object as stored in the record, **including** `agentSignature`, and with `reference` as stored (`{}` when the agent sent none). Approval and rejection records carry the `intentHash` of the decision they settle.

### 3.5 Server signature on a record

`signature = sig` by the server key (§4) over the **32 raw bytes** of `hash` (not the hex string, not JCS). The same acceptance rules apply to every Ed25519 signature in this format (`agentSignature`, the export `proof`, and the signatures on roots, checkpoints and proofs):

- Decode A (the public key) and R (the first 32 bytes of the signature) as in RFC 8032 §5.1.3: reject the signature if the encoding is not 32 bytes or if the recovered y-coordinate is ≥ p (p = 2²⁵⁵ − 19).
- Reject the signature if S (the last 32 bytes, read as a little-endian integer) is ≥ L, where L = 2²⁵² + 27742317777372353535851937790883648493 (RFC 8032 §5.1.7).
- Reject the signature if A or R is one of the eight points of order 1, 2, 4 or 8 on edwards25519. Implementations of the RFC 8032 verification equation disagree on these inputs (see RFC 8032 §8); both verifiers in this repository reject them, so a signature that only verifies under a cofactored check against a small-order key or R is still rejected. The eight compressed encodings are listed in [`fixtures/ed25519-strict-vectors.json`](../fixtures/ed25519-strict-vectors.json). Compare on the y-coordinate with the sign bit cleared, so that the non-canonical encodings with x = 0 and the sign bit set (`0100…80`, `ecff…ff`), which RFC 8032 §5.1.3 says must fail decoding, are rejected too.
- Then apply the RFC 8032 verification equation.

`fixtures/ed25519-strict-vectors.json` has a valid signature, a non-canonical S (S + L), the identity-key zero-signature case, and other small-order points. Both verifiers must agree on every vector.

### 3.6 Agent signature on an intent

`agentSignature = sig` by `intent.agentId` over `JCS(intent without agentSignature)`. The agent must be the credential subject (`credential.credentialSubject.id`); otherwise the gate answers `AGENT_MISMATCH`.

### 3.7 Export (`nachweis/v1`) and its proof

```jsonc
{
  "format": "nachweis/v1",
  "exportedAt": "…",
  "subject": "<id of the record this export is about>",
  "records": [ /* the subject and the records that follow from it, in chain order;
                  a session export holds the mandate's whole chain */ ],
  "credential": { /* the mandate: a W3C Verifiable Credential 2.0 */ },
  "issuerDidDocument": { /* optional: the did:web issuer's DID document as we know it */ },
  "server": "did:key:z6Mk…",           // the key that signs this export
  "serverKeys": [ /* only after a key rotation, §4 */ ],
  "proof": { "type": "Ed25519Canonical", "verificationMethod": "<server>", "signature": "<sig>" }
}
```

`proof.signature = sig` by `server` over `JCS(export without "proof")`, and `proof.verificationMethod` equals `server`. Every top-level field except `proof` is covered, so nothing may be added to a signed export.

Verifiers report that check as `exportProof`. `OK` means the signature verifies and `verificationMethod` is the server key. `FAIL` means a proof is present and does not verify. When the top-level `proof` is missing or null, the result is `exportProof: "ABSENT"` and a warning, and the export verdict is not ok, even if every record check passed: without the proof, `subject`, `credential` and the other top-level fields are not bound. `ABSENT` is not `OK` and not `FAIL`. The record checks still run and are reported on their own. A bare list of records is not an export and has no export proof. This is the export's signature only; it does not verify the credential's own proof (§7).

### 3.8 Revocation receipt and status at submission

These checks run only when the §2.4 keys are present. A record that omits them has no `revocation` or `revocationRead` result.

On a `revocation` record that carries any of `requestedBy`, `receivedAt`, `receivedAtClock` or `revocationSeq`, the result is `revocation`:

- `OK` when every one of those keys that is present follows §2.4.
- `FAIL (...)` when one does not. The first failure in that order is the one reported: `requestedBy`, then `receivedAt` (including `receivedAt` after `createdAt`, and a `createdAt` that is not in the §2.4 time form), then `receivedAtClock`, then `revocationSeq`, then a duplicate `revocationSeq` for the same `mandateId` in this export.

On an `execution` record that carries `statusAtSubmission`, the result is `revocationRead`. The object is `FAIL (...)` when it is not an object, when `readAt` or `revocationSeq` is missing, or when either value breaks §2.4. Otherwise the ordering below decides `OK`, `LAG` or `NOT_COMPARED`.

A `FAIL` here is a failed check. `ok` is false and `verdict` is `not_verified`. Hash and signature are reported on their own: a record can show `hash=OK` and `signature=OK` together with `revocation=FAIL` or `revocationRead=FAIL`.

Ordering uses an execution whose `statusAtSubmission` is well-formed, and revocation records in the same export that are themselves `revocation=OK`, carry both `receivedAt` and `revocationSeq`, use the operator clock (the key absent or `"operator"`), and have the same string `mandateId`. Such a revocation qualifies when its `revocationSeq` is strictly greater than `statusAtSubmission.revocationSeq` and its `receivedAt` is before `statusAtSubmission.readAt`, or the two are the same instant. When `receivedAt` is strictly earlier:

```text
revocationRead = LAG (revocation <id> seq <n> receivedAt <t> is before readAt <t> and above revocationSeq <seen>)
```

When the instants are equal, `revocationSeq` decides the order. A greater sequence means the read does not include that revocation:

```text
revocationRead = LAG (revocation <id> seq <n> receivedAt <t> equals readAt <t> and is above revocationSeq <seen>)
```

`<id>`, `<n>` and the `receivedAt` `<t>` are taken from the qualifying revocation with the smallest `revocationSeq`, then the lexicographically smaller string `id` (`?` when `id` is not a string). The `readAt` `<t>` and `<seen>` are the execution's. A sequence less than or equal to the sequence the read recorded is not `LAG`, including when the instants are equal.

If no revocation qualifies, and the export contains a revocation record with the same string `mandateId` that omits `receivedAt` or omits `revocationSeq`, the read was not ordered against that revocation:

```text
revocationRead = NOT_COMPARED (revocation <id> omits <fields>)
```

`<fields>` is `receivedAt`, `revocationSeq`, or `receivedAt and revocationSeq`: the absent keys on the incomparable revocation with the lexicographically smallest string `id` (`?` when `id` is not a string). A revocation that carries both keys but is `revocation=FAIL` does not by itself make the execution `NOT_COMPARED`. `LAG` wins when any comparable revocation qualifies, including when another same-mandate revocation omits a field.

Otherwise `revocationRead` is `OK`. `OK` means every same-mandate revocation that carries both fields and is `revocation=OK` was ordered against the read, and none qualified. An execution whose export contains no revocation record is still `OK` when `statusAtSubmission` is well-formed. A revocation of a different `mandateId`, including a parent mandate, is not compared, and it is not `NOT_COMPARED`.

`NOT_COMPARED` is not `OK`. It is not `NOT_CHECKED`: `NOT_CHECKED` is only the receipt resolver's drift layer when that layer is switched off (§8.4). `NOT_COMPARED` is not a failed integrity check. When every hash, signature, link and well-formedness check passed, `ok` stays true, `revocationReadsLagging` does not count it, and the text verdict does not add a clause for it. The record line shows `revocationRead=NOT_COMPARED`.

`LAG` is not a failed integrity check. When every hash, signature, link and well-formedness check passed, `ok` stays true. The text verdict is `VERIFIED (N revocation read lags a revocation received earlier)`, with `read`/`lags` when N is 1 and `reads`/`lag` otherwise. When the export is also a session slice (§3.3), that clause is added after the session-chain clause, in the same parentheses. The JSON report has `revocationReadsLagging`, including `0`. The text line shows `revocationRead=LAG`, in the same way a session export shows `link=GAP`.

`LAG` means those recorded values say the revocation was received, on the operator clock, before this status read or at the same instant with a higher sequence, and the sequence recorded at submission does not include it. It does not mean the signature failed. It does not mean the rail accepted or rejected the instruction, that the operator's clock is right, or that the revocation was effective. A revocation of a different `mandateId`, including a parent mandate, is not compared. A revocation without `receivedAt` or without `revocationSeq` is `NOT_COMPARED` on a same-mandate execution, not `OK` and not `LAG`. A revocation received after the read is not `LAG`. Equal timestamps are `LAG` only when the revocation's sequence is above the sequence the read recorded. The verifiers do not compare an execution's `createdAt` with `readAt`. No maximum interval between the decision and the read is defined or checked.

Times are compared as instants. An offset is applied; the strings are not compared as text. A date that is not a real civil day (for example month 13, or 29 February in a year that is not a leap year) is not a §2.4 time.

## 4. Server keys and rotation

One key signs records, exports, daily roots and checkpoints. We publish it, and every key that signed before it, at:

```text
GET https://api.prokura.network/v1/public/keys
```

`evidence` is the key that signs now. `keys` lists every key that has signed, oldest first, each with `kid`, `id` (did:key), `publicKeyMultibase`, `validFrom`, `validUntil` (`null` while active) and `status` (`active` or `retired`). A retired key stays in the list and verifies only what it signed inside its window. Every signed daily root also names the key in `server`.

When the records of an export span a rotation, the export carries `serverKeys`: the windows `{ id, validFrom, validUntil }` it relies on, including `server`. Each record is checked against the key whose window contains its `createdAt` (`validFrom ≤ createdAt < validUntil`), and against `server` when no window contains it.

**Pin the keys.** A file names its own signing key, and anyone who edits the file can swap it. Verify against the keys you got from us, not the key in the file:

```bash
prokura-verify nachweis.json --server-key did:key:z6Mk…            # one key
prokura-verify nachweis.json --server-key did:key:z6Mk…,did:key:z6Mk…  # the key ring after a rotation
```

## 5. Merkle trees and inclusion proofs

Every UTC day of evidence forms one Merkle tree, built as in RFC 9162 §2.1 (Certificate Transparency v2):

- **Leaves:** the records whose `createdAt` falls in `[date 00:00Z, date+1 00:00Z)`, in chain order. A leaf is the record's 32-byte `hash` (the raw bytes of the hex value): `leaf = SHA-256(0x00 ‖ hash)`.
- **Nodes:** `node = SHA-256(0x01 ‖ left ‖ right)`. The `0x00` and `0x01` prefixes are the domain separation between leaves and inner nodes.
- **Shape:** a tree of `n > 1` leaves splits at `k`, the largest power of two smaller than `n`: `MTH(D[0:n]) = node(MTH(D[0:k]), MTH(D[k:n]))`. A tree of one leaf is that leaf hash. An odd leaf is never duplicated: it is promoted to the next level unchanged.
- **Empty tree:** `SHA-256("")`. We never sign a root or checkpoint over zero records.

An inclusion proof (`GET /v1/evidence/{id}/proof` for a tenant, `GET /v1/session/evidence/{id}/proof` with a demo session token):

```jsonc
{
  "format": "merkle-proof/v1",          // or "merkle-checkpoint-proof/v1"
  "recordId": "01M…",
  "recordHash": "<64 hex>",
  "leafIndex": 0,
  "auditPath": ["<64 hex>", …],        // RFC 9162 §2.1.3.1, from the leaf upwards
  "root": { /* signed merkle-root/v1, §6 */ }   // "checkpoint" with merkle-checkpoint/v1 instead
}
```

To check it:

1. The signed root or checkpoint verifies against a pinned key (§6).
2. `recordHash` is the `hash` of the record in your Nachweis (`--record-hash`), and that Nachweis verifies.
3. With `r = SHA-256(0x00 ‖ bytes(recordHash))`, `fn = leafIndex` and `sn = treeSize − 1` (`treeSize` from the signed document, never from the proof alone), run RFC 9162 §2.1.3.2:

   ```text
   for p in auditPath:
       if sn == 0: fail
       if fn is odd or fn == sn:
           r = SHA-256(0x01 ‖ p ‖ r)
           if fn is even: while fn is even and fn != 0: fn >>= 1; sn >>= 1
       else:
           r = SHA-256(0x01 ‖ r ‖ p)
       fn >>= 1; sn >>= 1
   accept iff sn == 0 and r == root
   ```

`fixtures/merkle-vectors.json` has the roots and every audit path for trees of 0 to 9 leaves.

## 6. Signed daily roots and hourly checkpoints

| | Daily root | Hourly checkpoint |
|---|---|---|
| Endpoint | `GET https://api.prokura.network/v1/roots/{YYYY-MM-DD}` | `GET https://api.prokura.network/v1/roots/checkpoints/{YYYY-MM-DDTHH}`, `…/checkpoints/latest` |
| Covers | `[date 00:00Z, date+1 00:00Z)` | `[date 00:00Z, end of hour HH)`, cumulative within the day |
| Published | after the UTC day ends | after each hour ends |
| `format` | `merkle-root/v1` | `merkle-checkpoint/v1` |
| Fields | `date, treeSize, root, firstRecordId, lastRecordId, publishedAt, server, signature` | `id, date, from, to, treeSize, root, firstRecordId, lastRecordId, publishedAt, server, signature` |

`signature = sig` by `server` over `JCS(document without "signature")`. The `T23` checkpoint covers the whole day and has the daily root's value; earlier checkpoints of a day are prefixes of the same tree. Roots and checkpoints are stored append-only. Keep copies somewhere we do not control: a root you kept is a commitment we cannot rewrite.

## 7. What the offline verifiers in this repository check

| Check | Rule |
|---|---|
| `hash` | §3.2 |
| `link`, `mandateLink` | §3.3 |
| `signature` | §3.5, with the key from §4 |
| `intentHash` | §3.4 |
| `agentSignature` | §3.6 |
| `agentIsCredentialSubject` | §3.6 |
| `exportProof`, `serverKey`, `serverKeys` | §3.7, §4 |
| `revocation`, `revocationRead` | §3.8, only when the §2.4 fields are present |
| roots and checkpoints | §6 |
| inclusion proofs | §5 |

A missing or null top-level export proof is `exportProof: "ABSENT"` and the export is not ok (§3.7). Record checks still run.

A global link reported as `GAP` is not a failure. When every hash, signature and mandate link passes and the only non-passing global links are these gaps, `ok` stays true and `verdict` is `verified_session`, with `globalLinksNotCheckable` set to how many. The text verdict is `VERIFIED (session chain; N global links not checkable in this export)`. That proves the records and the mandate chain in the file. It does not prove that no other records exist on the global chain. A contiguous slice has no `GAP`: `verdict` is `verified` and the text is `VERIFIED`. Exit code `0` covers both. `not_verified` (exit `1`) is unchanged for a real link break, a broken mandate link, or any hash or signature failure.

`revocationRead` reported as `LAG` is not a failure either (§3.8). The records are intact. The recorded `receivedAt` is before the execution's `statusAtSubmission.readAt`, or the two are the same instant and the revocation's sequence is above the sequence that read recorded. When the instants are equal, `revocationSeq` decides. `ok` stays true, `revocationReadsLagging` counts those execution records, and the text verdict gains `N revocation read lags a revocation received earlier` (see §3.8 for the session-chain combination and the singular). Exit code `0` still covers it. A malformed §2.4 field is `FAIL` and is `not_verified`. `LAG` does not prove that the rail could still have stopped the payment, or that it could not.

`revocationRead` reported as `NOT_COMPARED` is not a failure, and it is not `OK`. A revocation of the same mandate omitted `receivedAt` or `revocationSeq`, so the read was not ordered against it. `ok` stays true. It is not counted in `revocationReadsLagging`, and the text verdict does not add a clause for it. `NOT_COMPARED` is not `NOT_CHECKED`: `NOT_CHECKED` is the receipt resolver's drift layer (§8.4). The verifiers do not compare an execution's `createdAt` with `readAt`. In v1 a revocation of a parent mandate is not compared with a child execution, so it does not make that execution `LAG` or `NOT_COMPARED`.

They do not:

- **Verify the credential's own proof** (`DataIntegrityProof`, `eddsa-rdfc-2022`). That needs RDF Dataset Canonicalization; use a Verifiable Credentials library. Demo mandates are granted with `grantedBy.method: "demo-unsigned"`.
- **Check revocation** against the credential's Bitstring Status List. That needs the network. §3.8 checks the shape of optional receipt and submission fields, and one ordering among values recorded in the file. It does not fetch a status list, re-run the gate, or decide whether a cancellation reached the rail in time.
- **Re-run the gate** on the recorded `gateState`, or verify the passkey assertions in approval and rejection records.

Our core verifier checks the credential proof, re-runs the gate on every recorded decision, verifies the passkey assertions, and checks revocation when it is given the status list. A record that passes the checks in this repository is intact and was signed by us; that is not the same as re-validating the decision.

A synthetic vector of a recorded parent-revocation cascade is in [`fixtures/synthetic-parent-revocation.json`](../fixtures/synthetic-parent-revocation.json): an otherwise-valid, unexpired child payment is `allow`, then a `revocation` record is written for its parent, then the same child is `deny` with `MANDATE_REVOKED`. As above, the verifiers in this repository check that those records are intact and signed; they do not re-run the gate or check status lists.

[`fixtures/synthetic-revocation-gap.json`](../fixtures/synthetic-revocation-gap.json) is a throwaway-key vector of a revocation that arrives after `allow` and before execution. The revocation's `receivedAt` is before the execution's `statusAtSubmission.readAt`, and the execution records `revocationSeq` 0. Both verifiers report `revocationRead=LAG` with `ok` true. That is the recorded ordering in §3.8. It is not a status-list check and it is not a decision about the payment.

[`fixtures/synthetic-revocation-equal-seq.json`](../fixtures/synthetic-revocation-equal-seq.json) is the same shape with `receivedAt` and `readAt` at the same instant and `revocationSeq` 1 above the execution's `0`. Both verifiers report `revocationRead=LAG` (`equals readAt`). [`fixtures/synthetic-revocation-not-compared.json`](../fixtures/synthetic-revocation-not-compared.json) keeps `requestedBy` and omits `receivedAt` and `revocationSeq`. Both verifiers report `revocationRead=NOT_COMPARED` with `ok` true.

## 8. Resolving a `receipt_id` (VAR/1, `profile: "nachweis/v1"`)

A checkout or receipt that follows the VAR/1 proposal ([ACP issue #329](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/329)) carries `{ "receipt_id": "<hex>", "profile": "nachweis/v1" }`. For this profile, `receipt_id` is the `hash` of the **execution** record, and the holder supplies the export. `resolve_receipt` (Python) and `resolveReceipt` (TypeScript) implement the steps below and return the same report, field for field.

### 8.1 The record the id names

`receipt_id` is 64 lowercase hex characters. Exactly one record in the export must carry it as `hash`. Its hash is recomputed with §3.2; a difference is `HASH_MISMATCH`. A record that is not an execution is `UNEXPECTED_KIND`.

### 8.2 Every record reached from the id is recomputed

`refId` on the execution must name exactly one record in the export: the decision. From there every further `refId` is followed while it resolves inside the export. **Each record reached is recomputed with §3.2**, not only the one the id names; any difference is `REF_HASH_MISMATCH`. A `refId` that points outside the export ends the walk and is reported as `EXTERNAL`, not as a failure (an export is a slice, as in §3.3).

### 8.3 The intent hash is derived, not compared

`intentHash` is computed from `decision.intent` with §3.4. It must equal the `intentHash` stored on the execution and on the decision, and, when the execution carries its own `intent`, the hash derived from that too. Comparing the two stored `intentHash` strings with each other is not enough: both can be left untouched while the intent is edited.

### 8.4 Drift (optional layer)

Only when §8.3 matched, the execution is compared with the approved intent, field by field: `amount` → `AMOUNT_DRIFT`, `currency` → `CURRENCY_DRIFT`, `rail` → `RAIL_DRIFT`, `payee.value` → `PAYEE_DRIFT`. Two values are the same when both are absent or their RFC 8785 forms are equal. Pass `drift=False` / `{ drift: false }` to skip this layer; the report then says `"drift": "NOT_CHECKED"`.

### 8.5 Codes

| Code | Meaning |
|---|---|
| `NO_RECORDS` | the export has no `records` |
| `INVALID_RECEIPT_ID` | `receipt_id` is not 64 lowercase hex characters |
| `RECORD_NOT_FOUND` | no record carries that `hash` |
| `AMBIGUOUS_RECORD` | more than one record carries that `hash` |
| `HASH_MISMATCH` | the named record does not recompute to `receipt_id` |
| `UNEXPECTED_KIND` | the named record is not an execution |
| `REF_MISSING` | the execution's `refId` is absent or not in the export |
| `AMBIGUOUS_REF` | a `refId` names more than one record |
| `REF_CYCLE` | following `refId` returns to a record already reached |
| `REF_HASH_MISMATCH` | a record reached from the id does not recompute to its `hash` |
| `INTENT_MISSING` | the decision has no `intent` object |
| `INTENT_HASH_MISMATCH` | an `intentHash` differs from the one derived from the intent |
| `AMOUNT_DRIFT`, `CURRENCY_DRIFT`, `RAIL_DRIFT`, `PAYEE_DRIFT` | §8.4 |

`ok` is true when there is no code. Codes come in the order of the steps above.

### 8.6 What this does not check

Recomputation shows that a record is the one its `hash` names. It does not show who wrote it: a record rewritten **together with** its own `hash` recomputes. The server signature (§3.5) is what binds a record to us, so run `verify_nachweis` / `verifyNachweis` with a pinned key on the same export as well. As §7 says for the verifiers, resolution does not verify the mandate credential's proof, check revocation, or re-run the gate.
