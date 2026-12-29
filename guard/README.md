Install from npm from version 0.1.0 on; before that, see the repository README for the from-a-clone install.

Zero-signup local MCP spending guardrail. Wrap any stdio MCP server, enforce a deterministic mandate, and write a hash-chained Nachweis.

```bash
npx prokura-guard --cap 50 --currency EUR --payees stripe.com,mollie.com --tools create_refund,pay_invoice -- node your-mcp-server.js
```

Enforces a local spending mandate on MCP tool calls and records each decision.

Apache-2.0. Source: https://github.com/prokura-network/prokura-verify
