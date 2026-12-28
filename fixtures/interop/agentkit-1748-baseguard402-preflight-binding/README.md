# coinbase/agentkit #1748: BaseGuard402 pre-flight receipt and Prokura `nachweis/v1` binding

Worked cross-receipt vectors for [coinbase/agentkit #1748](https://github.com/coinbase/agentkit/issues/1748).

1. **Stateless 402 offer and domain-to-`0x` DNS proof (`BaseGuard402`).** The canonical HTTP 402 `PAYMENT-REQUIRED` offer is hashed as `selected_requirement_digest` over `accepts[i] + x402Version` under RFC 8785 JCS. `_x402-payto.x402.baseguard402.xyz` DNS TXT (`dns_label_distance: 0`) shows that the domain authorized in the human mandate vouches for the `0x` `payTo` wallet.
2. **Human-signed mandate and stateful spend gate (`Prokura`).** Each bundle carries a signed `nachweis/v1` export. `mandate_id` and `intent_hash` are signed inside `x402-decision-v1` (`ed25519-rfc8032`) so both receipts join offline without shared runtime state. `intentHash` is SHA-256 of the signed intent for this x402 offer: amount `0.01` USDC, payee domain `x402.baseguard402.xyz`, resource `https://x402.baseguard402.xyz/api/v1/kyb-check`.

All keys in these vectors are throwaway test keys. The nested Nachweis uses the labeled seeds `agentkit-1748-baseguard402-preflight-binding/server` and `/agent`. The BaseGuard402 receipt uses the RFC 8032 section 7.1 vector 1 seed (public key `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`). None of these keys is a production key.

`nachweis/v1` amounts are two-decimal strings, and the x402 mapping in this repository refuses sub-cent prices. The 402 offer is therefore `10000` atomic USDC units (`0.01` USDC).

## Files

| File | What it shows |
|---|---|
| [`bundle-allow.json`](bundle-allow.json) | Domain mandate (`x402.baseguard402.xyz`, `capPerTx: 0.02`, `fourEyesAbove: 0.01`, `rails: ["x402"]`) plus DNS `_x402-payto` proof plus matching `mandate_id` and `intent_hash`. Nested `nachweis/v1` verifies. `composed_decision` is `allow`. |
| [`verify-allow.json`](verify-allow.json) | TypeScript CLI `--json` report for `bundle-allow.json`. `ok` is true. |
| [`bundle-four-eyes-stepup.json`](bundle-four-eyes-stepup.json) | Same `0.01` USDC offer with `fourEyesAbove: 0.00` and `stepUpApproved: false`. Nested Nachweis uses `decision: "step_up"` and reason `FOUR_EYES_REQUIRED`. BaseGuard402 still records its own `escalate` / `FOUR_EYES_STEP_UP_REQUIRED` tokens. |
| [`verify-four-eyes-stepup.json`](verify-four-eyes-stepup.json) | Matching report: `composed_decision` is `step_up`, `ok` is true. |
| [`bundle-tampered-intent.json`](bundle-tampered-intent.json) | Negative vector: the allow BaseGuard402 receipt is presented against a separately signed `nachweis/v1` allow whose `intentHash` binds a different intent. The nested Nachweis still verifies. The join fails with `INTENT_HASH_MISMATCH`. |
| [`verify-tampered-intent.json`](verify-tampered-intent.json) | Matching failing report: `nachweis` is `OK`, `intentHash` is `MISMATCH`, `ok` is false. |

Verify offline, pinning the throwaway Nachweis server key named in the bundle:

```bash
prokura-verify bundle-allow.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-allow.json"))["server"])')" --json
prokura-verify bundle-four-eyes-stepup.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-four-eyes-stepup.json"))["server"])')" --json
prokura-verify bundle-tampered-intent.json --server-key "$(python3 -c 'import json; print(json.load(open("bundle-tampered-intent.json"))["server"])')" --json
```

The offline verifier checks the nested Nachweis signatures, the BaseGuard402 receipt signature, the requirement digest, and the `mandate_id` / `intent_hash` join. It does not re-run the gate.
