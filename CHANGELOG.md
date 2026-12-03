# Changelog

## Unreleased

- `@prokura/x402-guard`: a `nano:mainnet` requirement with asset `XNO` maps to currency `XNO` (30 decimals, amounts in raw), so a mandate with XNO limits can judge it. Native assets match only on their own network (`KNOWN_NATIVE_ASSETS`); before this the guard refused the challenge as an unknown asset.
- Ed25519 (§3.5): small-order points are now matched on y with the sign bit cleared, in both verifiers. Before this, the Python verifier accepted zero-secret forgeries under the non-canonical keys `0100…80` and `ecff…ff` (x = 0, sign bit set), and the TypeScript verifier rejected them only because OpenSSL does. Severity is low: a verifier pinned to the published keys (`--server-key`) was not affected; only a document whose own embedded key was trusted. Three new vectors in `fixtures/ed25519-strict-vectors.json`, and `examples/correctover-corpus/` replays the third-party [Correctover verifier-divergence corpus](https://github.com/DSHCorrectover/verifier-divergence-corpus) (MIT/CC0) against both verifiers. Raised on [AP2 issue #118](https://github.com/google-agentic-commerce/AP2/issues/118).
- `fixtures/synthetic-parent-revocation.json`: a shareable, throwaway-key vector of a recorded parent-revocation cascade (an unexpired child `allow`, a parent `revocation` record, then the same child `deny` with `MANDATE_REVOKED`). The offline verifiers check integrity and signatures only; they do not re-run the gate or check status lists (§7). Raised on [AP2 issue #386](https://github.com/google-agentic-commerce/AP2/issues/386).
- `resolve_receipt` (Python) and `resolveReceipt` (TypeScript) resolve a VAR/1 `receipt_id` with `profile: "nachweis/v1"` against an export (format document §8). Every record reached from the id is recomputed, so a decision edited in place is `REF_HASH_MISMATCH`, and the intent hash is derived from `decision.intent` instead of comparing stored strings. Both return the same report. Raised on [ACP issue #329](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol/issues/329).

## 0.2.0 (2026-11-30)

The open verifiers, the Nachweis specification, MCP client configs and `server.json` are 0.2.0. The live MCP server "Prokura Authority" at https://prokura.network/mcp reports the same version. Git tag `v0.2.0` points at commit `e8a966e`, and the GitHub release [v0.2.0](https://github.com/prokura-network/prokura-verify/releases/tag/v0.2.0) was published at 2026-11-30T15:28:56Z.

- Nachweis specification published in our own words, with inclusion proofs (`merkle-proof/v1`, `merkle-checkpoint-proof/v1`) and key rotation (`serverKeys`).
- Ed25519 verification is strict and identical in Python and TypeScript (fixed vector corpus in `fixtures/ed25519-strict-vectors.json`).
- `@prokura/x402-guard`: checks every x402 payment against a Prokura mandate.
- MCP tool annotations documented with all five hints, matching `tools/list` on the live server. The live server exposes seven tools: `prokura_request_mandate`, `prokura_check`, `prokura_pay`, `prokura_evidence`, `prokura_mandate`, `store_catalog` and `store_quote`. `prokura_pay` is the destructive, open-world tool.
- `config/`: a Claude Code command and a README that says where each config goes.
- Versions: `server.json`, the Python package and the TypeScript package are 0.2.0. CI fails if the three drift apart.
- Official MCP Registry: [`network.prokura/authority` 0.2.0](https://registry.modelcontextprotocol.io/v0.1/servers/network.prokura%2Fauthority/versions/0.2.0) was published on 2026-11-30 (09:47 Europe/Berlin), status active, `isLatest` true. Version 0.1.0 remains listed and active.

Not in this release: the Python and TypeScript packages are not on PyPI or npm yet (install from this repository). The gate and the core service are not in this repository.

## 0.1.0

- Nachweis verifiers in Python and TypeScript, MCP examples and client configs.
