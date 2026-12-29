# prokura-verify 0.4.0

Draft release notes. The git tag and GitHub release are created after this change is merged.

## What's new

- Interop fixture packs under `fixtures/interop/` for public discussions: AP2 #393 (including TruceHQ and `review_binding`), OpenSSF #66 and #61, ACP #343 and #340, x402 #4116, and coinbase/agentkit #1748 BaseGuard402.
- ACP PR #343 conformance runner for the 31 cases at commit `13b9b7ac2bdbf46228d3091b56be6c03b5348fb2`. The runner stays in the repository and in CI. It is not included in the published packages.
- `prokura-guard` 0.1.0: wrap a local stdio MCP server with a spending mandate and write a Nachweis that `prokura-verify` checks offline.
- Packaging for PyPI and npm: Python `prokura-verify` 0.4.0, TypeScript `prokura-verify` 0.4.0 (renamed from `@prokura/verify`), and `prokura-guard` 0.1.0.
- Python 3.10 or newer is required.

## Install

These commands apply after the packages are on the registries. Until then, use the from-a-clone and git installs in the repository README.

```bash
pip install prokura-verify
npm install prokura-verify
npx prokura-guard --help
```

From a clone today:

```bash
pip install "git+https://github.com/prokura-network/prokura-verify#subdirectory=verifier/python"
# or: cd verifier/python && pip install -e .

git clone https://github.com/prokura-network/prokura-verify
cd prokura-verify/verifier/typescript && npm install && npm run build
node dist/cli.js nachweis.json --server-key did:key:z6Mk...

cd prokura-verify/guard && npm install && npm run build
node dist/cli.js --help
```

## Scope

Checks integrity and signatures; does not prove that money moved, that a person approved the payment, or that the gate's rules were applied.

`prokura-guard`: Enforces a local spending mandate on MCP tool calls and records each decision.
