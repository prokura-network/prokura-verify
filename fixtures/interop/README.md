# Cross-WG interoperability fixtures

Synthetic vectors for public standards discussions. Each signed file uses a deterministic throwaway Ed25519 key labeled in the file `note`. None of these keys is a Prokura production key. The gate is not in this repository. [`prokura-verify`](../../verifier) checks integrity and signatures only ([format §7](../../docs/nachweis-format.md#7-what-the-offline-verifiers-in-this-repository-check)).

| Directory | Discussion | What the pair shows |
|---|---|---|
| [`ap2-trucehq-ambiguous-description/`](ap2-trucehq-ambiguous-description/) | [Google AP2 #393](https://github.com/google-agentic-commerce/AP2/issues/393) (TruceHQ) | Signed user words `"running shoes, size 42, not white, under $120"` with a cream item at 95.00 USD; a post-signing description edit fails verification |
| [`ap2-393-review-binding/`](ap2-393-review-binding/) | [Google AP2 #393](https://github.com/google-agentic-commerce/AP2/issues/393) (VoiceScapee, TruceHQ, Lucas-8112) | Signed `review_binding` over the rendered review summary; `language_tag` `en-US` and `terms_locale` `de-DE` while amount, payee and item match; a post-signing `terms_locale` edit fails verification |
| [`ossf-66-signed-refusal-replay/`](ossf-66-signed-refusal-replay/) | [OpenSSF AI/ML Security WG #66](https://github.com/ossf/ai-ml-security/issues/66) | Signed `deny` bound to the refused intent; the same signatures presented against a mutated amount, a different payee, amount `"150.0"` instead of `"150.00"`, an NFD payee name, or duplicate `intent.amount` keys fail `intentHash` and the record signature |
| [`ossf-61-revocation-tie/`](ossf-61-revocation-tie/) | [OpenSSF AI/ML Security WG #61](https://github.com/ossf/ai-ml-security/issues/61) | Same-instant revocation / status-read pair with and without `revocationSeq`; integrity still verifies; ordering is `LAG` or `NOT_COMPARED` |
| [`acp-343-approved-state-binding/`](acp-343-approved-state-binding/) | [ACP PR #343](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/pull/343) | Official `conformance.approved_completion.json` run (`CONFORMANCE.md`) plus earlier signed-state fixtures: canonical digest, buyer signature, match vector, and a tampered session whose `/complete` refusal carries both hashes |
| [`acp-340-evidence-links/`](acp-340-evidence-links/) | [ACP SEP #340](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/340) | `evidence.record_digest` over exact carried `nachweis/v1` octets; pretty versus compact re-serialization; refused `complete` linked to a signed `DENY` with no order; digest and settled-amount negatives |
| [`x402-4116-signed-delivery-receipt/`](x402-4116-signed-delivery-receipt/) | [x402 #4116](https://github.com/x402-foundation/x402/issues/4116) | Seller-signed delivery receipt, buyer countersignature, hash-chained timeout refusal, and tampered-chain / tampered-body negatives |
| [`agentkit-1748-baseguard402-preflight-binding/`](agentkit-1748-baseguard402-preflight-binding/) | [coinbase/agentkit #1748](https://github.com/coinbase/agentkit/issues/1748) | BaseGuard402 `x402-decision-v1` receipt joined to a signed `nachweis/v1` export by `mandate_id` and `intent_hash`; four-eyes `step_up`; tampered-intent rejection |

Regenerate (throwaway keys, deterministic seeds):

```bash
cd verifier/typescript && npx tsx scripts/make-interop-vectors.ts
```

`verify-*.json` is the TypeScript CLI report (`--json`). The Python CLI reports the same fields in a different key order. Tests in both suites pin the committed reports against a fresh CLI run.

These files do not change existing fixtures under `fixtures/` or the verifier.
