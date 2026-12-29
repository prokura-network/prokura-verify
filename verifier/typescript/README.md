Install from npm from version 0.4.0 on; before that, see the repository README for the from-a-clone install.

Offline verifier for Prokura Nachweis exports, authorisation evidence, signed roots and checkpoints, and Merkle inclusion proofs.

```bash
npm install prokura-verify
npx prokura-verify nachweis.json --server-key did:key:z6Mk...
```

Checks integrity and signatures; does not prove that money moved, that a person approved the payment, or that the gate's rules were applied.

Apache-2.0. Source: https://github.com/prokura-network/prokura-verify
