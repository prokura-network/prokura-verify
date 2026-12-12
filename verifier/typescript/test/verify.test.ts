import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  GENESIS, canonicalize, ed25519Ok, intentHash, recordHash, verdictLine, verifyNachweis, verifyRoot, verifyProof, verifyAny, merkleLeaf, merkleNode,
  merkleRoot, inclusionProof, verifyInclusion, recordLeaf, serverKeyAt,
} from "../src/index.js";

const fx = (f: string) => JSON.parse(readFileSync(new URL(`../../../fixtures/${f}`, import.meta.url), "utf8"));
// Our evidence server key, as published at GET https://api.prokura.network/v1/public/keys and in every signed daily root.
const SERVER = "did:key:z6MksY9Gi8N1cbigCxWyR53eLdiTUUTaxq2A1c6mZe5Lea4L";
const REAL = ["nachweis-demo-allow.json", "nachweis-demo-step-up.json", "nachweis-demo-deny.json"];

for (const f of REAL) {
  test(`real demo Nachweis verifies: ${f}`, () => {
    const r = verifyNachweis(fx(f), { serverKey: SERVER });
    assert.equal(r.ok, true, JSON.stringify(r, null, 2));
    assert.equal(r.exportProof, "OK");
    assert.equal(r.verdict, "verified");
    assert.equal(r.globalLinksNotCheckable, 0);
    for (const rec of r.records) {
      assert.equal(rec.hash, "OK");
      assert.equal(rec.signature, "OK");
      assert.match(String(rec.mandateLink), /^OK/);
      assert.equal(String(rec.link).startsWith("GAP"), false);
    }
  });
}

test("signed daily root verifies with the pinned key", () => {
  assert.equal(verifyRoot(fx("root-2026-11-25.json"), { serverKey: SERVER }).ok, true);
});

test("tampered amount breaks the hash", () => {
  const d = fx("nachweis-demo-allow.json");
  d.records[1].amount = "1200.00";
  const r = verifyNachweis(d, { serverKey: SERVER });
  assert.equal(r.ok, false);
  assert.equal(r.records[1].hash, "FAIL");
});

test("tampered decision breaks the hash", () => {
  const d = fx("nachweis-demo-deny.json");
  d.records[6].decision = "allow";
  d.records[6].reasons = ["OK"];
  assert.equal(verifyNachweis(d, { serverKey: SERVER }).records[6].hash, "FAIL");
});

test("re-hashed but unsigned record fails the signature", () => {
  const d = fx("nachweis-demo-allow.json");
  d.records[1].amount = "99.00";
  d.records[1].hash = recordHash(d.records[1]);
  const r = verifyNachweis(d, { serverKey: SERVER });
  assert.equal(r.records[1].hash, "OK");
  assert.equal(r.records[1].signature, "FAIL");
  assert.equal(r.ok, false);
});

test("removed record breaks the chain", () => {
  const d = fx("nachweis-demo-allow.json");
  d.records.splice(2, 1);
  const r = verifyNachweis(d, { serverKey: SERVER });
  assert.equal(r.records[2].link, "FAIL");
  assert.equal(r.ok, false);
});

test("wrong pinned key fails signatures", () => {
  const r = verifyNachweis(fx("nachweis-demo-allow.json"), { serverKey: fx("synthetic-chain.json").server });
  assert.equal(r.ok, false);
  assert.match(String(r.serverKey), /^FAIL/);
  assert.match(String(r.records[0].signature), /^FAIL/);
});

test("tampered export body fails the export proof", () => {
  const d = fx("nachweis-demo-allow.json");
  d.subject = "01M8C9B9F958TJ6SCM74T1FGED";
  assert.equal(verifyNachweis(d, { serverKey: SERVER }).exportProof, "FAIL");
});

// Same sentence both verifiers append. Pinned here so a wording drift fails the suite.
const ABSENT =
  "export has no top-level proof: subject, credential and the other top-level fields are not bound by a signature (§3.7)";

function recordsIntact(report: { records: Array<Record<string, unknown>> }) {
  assert.ok(report.records.length > 0);
  for (const rec of report.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
}

test("export with no top-level proof is ABSENT and not verified", () => {
  const deleted = fx("nachweis-demo-allow.json");
  delete deleted.proof;
  const r = verifyNachweis(deleted, { serverKey: SERVER });
  assert.equal(r.exportProof, "ABSENT");
  assert.deepEqual(r.warnings, [ABSENT]);
  assert.equal(r.ok, false);
  recordsIntact(r);
  // The credential's own proof is not the export proof, and is not verified here.
  assert.equal(deleted.credential.proof.type, "DataIntegrityProof");

  const nullProof = fx("nachweis-demo-allow.json");
  nullProof.proof = null;
  const n = verifyNachweis(nullProof, { serverKey: SERVER });
  assert.equal(n.exportProof, "ABSENT");
  assert.deepEqual(n.warnings, [ABSENT]);
  assert.equal(n.ok, false);
  recordsIntact(n);

  const subject = fx("nachweis-demo-allow.json");
  delete subject.proof;
  subject.subject = "tampered-subject";
  const s = verifyNachweis(subject, { serverKey: SERVER });
  assert.equal(s.exportProof, "ABSENT");
  assert.equal(s.ok, false);
  recordsIntact(s);

  const issued = fx("nachweis-demo-allow.json");
  delete issued.proof;
  issued.credential.validFrom = "1999-01-01T00:00:00.000Z";
  issued.credential.issuanceDate = "1999-01-01T00:00:00.000Z";
  const i = verifyNachweis(issued, { serverKey: SERVER });
  assert.equal(i.exportProof, "ABSENT");
  assert.equal(i.ok, false);
  recordsIntact(i);

  // Record checks still run when the proof is gone.
  const edited = fx("nachweis-demo-allow.json");
  delete edited.proof;
  edited.records[1].amount = "1200.00";
  const e = verifyNachweis(edited, { serverKey: SERVER });
  assert.equal(e.exportProof, "ABSENT");
  assert.equal(e.ok, false);
  assert.equal(e.records[1].hash, "FAIL");

  // A proof that is present is unchanged: valid, invalid, or an empty object.
  const ok = verifyNachweis(fx("nachweis-demo-allow.json"), { serverKey: SERVER });
  assert.equal(ok.ok, true);
  assert.equal(ok.exportProof, "OK");
  assert.equal(ok.warnings.includes(ABSENT), false);
  const bad = fx("nachweis-demo-allow.json");
  bad.subject = "x";
  const failed = verifyNachweis(bad, { serverKey: SERVER });
  assert.equal(failed.exportProof, "FAIL");
  assert.equal(failed.ok, false);
  assert.equal(failed.warnings.includes(ABSENT), false);
  const empty = fx("nachweis-demo-allow.json");
  empty.proof = {};
  const emptyR = verifyNachweis(empty, { serverKey: SERVER });
  assert.equal(emptyR.exportProof, "FAIL");
  assert.equal(emptyR.warnings.includes(ABSENT), false);
  // A non-object proof value is not "no proof"; that path is unchanged (no exportProof).
  const weird = fx("nachweis-demo-allow.json");
  weird.proof = "not-an-object";
  const weirdR = verifyNachweis(weird, { serverKey: SERVER });
  assert.equal(weirdR.exportProof, undefined);
  assert.equal(weirdR.warnings.includes(ABSENT), false);

  const unpinned = fx("nachweis-demo-allow.json");
  delete unpinned.proof;
  const u = verifyNachweis(unpinned);
  assert.equal(u.exportProof, "ABSENT");
  assert.equal(u.ok, false);
  assert.equal(u.warnings.length, 2);
  assert.equal(u.warnings[1], ABSENT);
  assert.match(u.warnings[0], /self-asserted/);

  const casePath = new URL("../../../fixtures/profiles/proof-absent.json", import.meta.url);
  const profile = JSON.parse(readFileSync(casePath, "utf8"));
  assert.equal(profile.export.proof, undefined);
  assert.equal(profile.export.credential.proof.type, "DataIntegrityProof");
  const got = verifyNachweis(profile.export, { serverKey: profile.verify.serverKey });
  assert.equal(got.exportProof, "ABSENT");
  assert.equal(got.ok, false);
  assert.deepEqual(
    { ok: got.ok, exportProof: got.exportProof, warnings: got.warnings },
    profile.verify.expect,
  );
});

test("a bare list of records has no export proof", () => {
  const records = fx("nachweis-demo-allow.json").records;
  const r = verifyNachweis(records, { serverKey: SERVER });
  assert.equal(r.exportProof, undefined);
  assert.deepEqual(r.warnings, []);
  assert.equal(r.ok, true);
  recordsIntact(r);
});

test("tampered root fails", () => {
  const d = fx("root-2026-11-25.json");
  d.treeSize = 1;
  assert.equal(verifyRoot(d, { serverKey: SERVER }).ok, false);
});

test("synthetic chain (v1 + v2 from genesis) verifies the records; the export proof is absent", () => {
  const d = fx("synthetic-chain.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  // This fixture is a record chain: the generator writes no export proof (it also
  // carries a note). The records verify; the export verdict is ABSENT.
  assert.equal(r.exportProof, "ABSENT");
  assert.equal(r.ok, false);
  assert.equal(r.warnings.includes(ABSENT), true);
  assert.equal(r.records[0].link, "OK (genesis)");
  assert.equal(r.records[1].mandateLink, "OK (genesis)");
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
});

test("RFC 8785 vectors", () => {
  for (const v of fx("jcs-vectors.json")) assert.equal(canonicalize(v.input), v.canonical);
});

test("Merkle prefixes", () => {
  const a = merkleLeaf(Buffer.from("a"));
  assert.equal(a.length, 32);
  assert.notDeepEqual(merkleNode(a, a), merkleLeaf(Buffer.concat([a, a])));
});

test("signatures are base64url with padding (86 characters + \"==\")", () => {
  const sigs = [
    ...REAL.flatMap((f) => { const d = fx(f); return [...d.records.map((r: any) => r.signature), d.proof.signature]; }),
    fx("root-2026-11-25.json").signature,
  ];
  for (const s of sigs) assert.match(s, /^[A-Za-z0-9_-]{86}==$/);
});

test("Merkle vectors: roots and audit paths (RFC 9162)", () => {
  const { vectors } = fx("merkle-vectors.json");
  assert.equal(vectors[0].root, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"); // SHA-256("")
  for (const v of vectors) {
    const leaves = v.recordHashes.map(recordLeaf);
    assert.equal(Buffer.from(merkleRoot(leaves)).toString("hex"), v.root, `size ${v.treeSize}`);
    leaves.forEach((leaf: Uint8Array, m: number) => {
      assert.deepEqual(inclusionProof(m, leaves).map((h) => Buffer.from(h).toString("hex")), v.auditPaths[m]);
      const path = v.auditPaths[m].map((h: string) => Buffer.from(h, "hex"));
      assert.equal(verifyInclusion(leaf, m, v.treeSize, path, Buffer.from(v.root, "hex")), true);
      if (v.treeSize > 1) {
        assert.equal(verifyInclusion(leaf, (m + 1) % v.treeSize, v.treeSize, path, Buffer.from(v.root, "hex")), false, "wrong index");
      }
    });
  }
});

test("Merkle: an odd leaf is promoted, never duplicated", () => {
  const [a, b, c] = ["a", "b", "c"].map((x) => merkleLeaf(Buffer.from(x)));
  assert.deepEqual(merkleRoot([a, b, c]), merkleNode(merkleNode(a, b), c));
  assert.notDeepEqual(merkleRoot([a, b, c]), merkleRoot([a, b, c, c]));
});

test("signed inclusion proofs verify (daily root and hourly checkpoint)", () => {
  const p = fx("synthetic-proofs.json");
  const key = fx("synthetic-chain.json").server;
  const chain = fx("synthetic-chain.json");
  const r = verifyProof(p.rootProof, { serverKey: key, recordHash: chain.records[1].hash });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.record, "OK");
  const c = verifyAny(p.checkpointProof, { serverKey: key, recordHash: chain.records[2].hash });
  assert.equal(c.kind, "proof");
  assert.equal(c.ok, true, JSON.stringify(c, null, 2));
  assert.equal(verifyAny(p.checkpointProof.checkpoint, { serverKey: key }).ok, true);
});

test("tampered inclusion proofs fail", () => {
  const key = fx("synthetic-chain.json").server;
  const chain = fx("synthetic-chain.json");
  const cases: Array<[string, (p: any) => void]> = [
    ["leaf index", (p) => { p.leafIndex = 0; }],
    ["record hash", (p) => { p.recordHash = chain.records[0].hash; }],
    ["audit path", (p) => { p.auditPath[0] = "0".repeat(64); }],
    ["root value", (p) => { p.root.root = "0".repeat(64); }],
    ["tree size", (p) => { p.root.treeSize = 4; }],
  ];
  for (const [name, edit] of cases) {
    const p = fx("synthetic-proofs.json").rootProof;
    edit(p);
    assert.equal(verifyProof(p, { serverKey: key }).ok, false, name);
  }
  const p = fx("synthetic-proofs.json").rootProof;
  assert.equal(verifyProof(p, { serverKey: key, recordHash: chain.records[0].hash }).ok, false, "bound to another record");
  assert.equal(verifyProof(p, { serverKey: SERVER }).ok, false, "unpinned key");
});

test("key rotation: each record is checked against the key valid at its createdAt", () => {
  const d = fx("synthetic-rotation.json");
  const ring = d.serverKeys.map((k: any) => k.id);
  const r = verifyNachweis(d, { serverKey: ring });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.serverKeys, "OK");
  // Pinning only the current key rejects the record signed by the retired key.
  const cur = verifyNachweis(d, { serverKey: d.server });
  assert.equal(cur.ok, false);
  assert.match(String(cur.records[0].signature), /^FAIL/);
  assert.equal(cur.records[1].signature, "OK");
  // Moving the rotation time makes the first record check against the wrong key.
  const t = fx("synthetic-rotation.json");
  t.serverKeys[0].validUntil = t.serverKeys[1].validFrom = "2026-02-01T08:00:00.000Z";
  assert.equal(verifyNachweis(t, { serverKey: ring }).ok, false);
});

// §4: a window contains createdAt when validFrom <= createdAt < validUntil.
// The instant at validUntil is outside that window: the next window when one
// starts there, otherwise the fallback server key. validUntil null is the
// active key and has no end (docs/nachweis-format.md §4).
const windowOld = "did:key:old";
const windowNew = "did:key:new";
const windowFallback = "did:key:server";
const closedWindows = [
  { id: windowOld, validFrom: "2026-02-01T10:00:00.000Z", validUntil: "2026-02-01T11:00:00.000Z" },
  { id: windowNew, validFrom: "2026-02-01T11:00:00.000Z", validUntil: "2026-02-01T12:00:00.000Z" },
];
const openWindows = [
  { id: windowOld, validFrom: "2026-02-01T10:00:00.000Z", validUntil: "2026-02-01T11:00:00.000Z" },
  { id: windowNew, validFrom: "2026-02-01T11:00:00.000Z", validUntil: null },
];
const windowBoundaryCases: Array<[string, unknown, string, string]> = [
  ["1ms-before-start", closedWindows, "2026-02-01T09:59:59.999Z", windowFallback],
  ["at-start", closedWindows, "2026-02-01T10:00:00.000Z", windowOld],
  ["1ms-after-start", closedWindows, "2026-02-01T10:00:00.001Z", windowOld],
  ["1ms-before-end", closedWindows, "2026-02-01T10:59:59.999Z", windowOld],
  ["at-end-belongs-to-next-window", closedWindows, "2026-02-01T11:00:00.000Z", windowNew],
  ["1ms-after-shared-boundary", closedWindows, "2026-02-01T11:00:00.001Z", windowNew],
  ["1ms-before-final-end", closedWindows, "2026-02-01T11:59:59.999Z", windowNew],
  ["at-final-end", closedWindows, "2026-02-01T12:00:00.000Z", windowFallback],
  ["1ms-after-final-end", closedWindows, "2026-02-01T12:00:00.001Z", windowFallback],
  ["open-1ms-before-start", openWindows, "2026-02-01T10:59:59.999Z", windowOld],
  ["open-at-start", openWindows, "2026-02-01T11:00:00.000Z", windowNew],
  ["open-1ms-after-start", openWindows, "2026-02-01T11:00:00.001Z", windowNew],
  ["open-window-has-no-end", openWindows, "2026-03-01T00:00:00.000Z", windowNew],
];
for (const [name, keys, createdAt, expected] of windowBoundaryCases) {
  test(`serverKeyAt §4 boundary: ${name}`, () => {
    assert.equal(serverKeyAt(keys, createdAt, windowFallback), expected);
  });
}

const b64urlPad = (raw: Uint8Array) => {
  const s = Buffer.from(raw).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
};

test("Ed25519 strict vectors: both verifiers reject small-order A/R and S >= L", () => {
  const corpus = fx("ed25519-strict-vectors.json");
  assert.equal(corpus.smallOrderPoints.length, 8);
  for (const v of corpus.vectors) {
    const pub = Buffer.from(v.publicKey, "hex");
    const sig = Buffer.from(v.signature, "hex");
    const msg = Buffer.from(v.message, "hex");
    const ok = ed25519Ok(pub, b64urlPad(sig), msg);
    assert.equal(ok, v.expect === "accept", v.id);
  }
  const identity = Buffer.from(corpus.smallOrderPoints.find((p: { id: string }) => p.id === "identity").publicKey, "hex");
  const msg = Buffer.from("3cbb6b2c1031230eb49f3f7169812d2cc9ffd9123ec140287739334bb4136e6b", "hex");
  const zeroS = Buffer.alloc(32);
  for (const point of corpus.smallOrderPoints) {
    const pt = Buffer.from(point.publicKey, "hex");
    assert.equal(ed25519Ok(pt, b64urlPad(Buffer.concat([identity, zeroS])), msg), false, point.id + " as A");
    assert.equal(ed25519Ok(identity, b64urlPad(Buffer.concat([pt, zeroS])), msg), false, point.id + " as R");
  }
});

test("non-canonical S on a real record fails the signature, not the hash", () => {
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const d = fx("nachweis-demo-allow.json");
  const rec = d.records[1];
  const raw = Buffer.from(rec.signature, "base64url");
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) + BigInt(raw[i]);
  const sPlus = s + L;
  const newS = Buffer.alloc(32);
  let n = sPlus;
  for (let i = 0; i < 32; i++) { newS[i] = Number(n & 0xffn); n >>= 8n; }
  rec.signature = b64urlPad(Buffer.concat([raw.subarray(0, 32), newS]));
  const r = verifyNachweis(d, { serverKey: SERVER });
  assert.equal(r.records[1].hash, "OK");
  assert.equal(r.records[1].signature, "FAIL");
  assert.equal(r.ok, false);
});

test("synthetic parent-revocation cascade verifies, and records the allow / revoke / deny sequence", () => {
  const d = fx("synthetic-parent-revocation.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records.length, 3);
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
    assert.match(String(rec.mandateLink), /^OK/);
  }
  assert.equal(r.records[0].link, "OK (genesis)");
  assert.equal(r.records[1].mandateLink, "OK (genesis)");

  const [allow, revocation, deny] = d.records;
  assert.equal(allow.kind, "pay");
  assert.equal(allow.decision, "allow");
  assert.deepEqual(allow.reasons, ["OK"]);
  assert.equal(allow.gateState.revocationBit, false);
  assert.equal(allow.mandateId, "C1");
  assert.equal(d.credential.credentialSubject.delegation.parent, "P1");

  assert.equal(revocation.kind, "revocation");
  assert.equal(revocation.decision, null);
  assert.deepEqual(revocation.reasons, []);
  assert.equal(revocation.intent, null);
  assert.equal(revocation.gateState, null);
  assert.equal(revocation.mandateId, d.credential.credentialSubject.delegation.parent);

  assert.equal(deny.kind, "pay");
  assert.equal(deny.decision, "deny");
  assert.deepEqual(deny.reasons, ["MANDATE_REVOKED"]);
  assert.equal(deny.gateState.revocationBit, true);
  assert.equal(deny.mandateId, allow.mandateId);
  assert.equal(deny.agentId, allow.agentId);
  assert.equal(deny.amount, allow.amount);
  assert.equal(deny.currency, allow.currency);
  assert.deepEqual(deny.payee, allow.payee);

  // The child is still inside its validity window at the deny. The public
  // verifier does not check this, or revocation; it is part of the recorded vector.
  assert.ok(d.credential.validFrom <= allow.gateState.now);
  assert.ok(deny.gateState.now < d.credential.validUntil);
  assert.equal(d.credential.credentialSubject.id, deny.intent.agentId);
  assert.equal(r.records[0].agentSignature, "OK");
  assert.equal(r.records[0].agentIsCredentialSubject, "OK");
  assert.equal(r.records[2].agentSignature, "OK");
  assert.equal(r.records[2].agentIsCredentialSubject, "OK");
  assert.equal(r.records[1].agentSignature, undefined);
});

test("tampered parent-revocation deny breaks the hash, not the child's validity window", () => {
  const d = fx("synthetic-parent-revocation.json");
  d.records[2].decision = "allow";
  d.records[2].reasons = ["OK"];
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.records[2].hash, "FAIL");
  assert.equal(r.ok, false);
});

// Two mandates interleaved on the global chain, then one mandate exported alone.
// A1, B1, A2, B2, A3. Session A is A1, A2, A3. A2 and A3 point at B, which is absent.

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (b: Uint8Array) => {
  let n = BigInt("0x" + Buffer.from(b).toString("hex"));
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  let pad = 0;
  for (const byte of b) { if (byte === 0) pad++; else break; }
  return "1".repeat(pad) + s;
};
const b64urlPadded = (b: Uint8Array) => {
  const s = Buffer.from(b).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
};
function throwawayKey(): { privateKey: KeyObject; did: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  return { privateKey, did: "did:key:z" + b58(Buffer.concat([Buffer.from([0xed, 0x01]), raw])) };
}
const signHash = (hashHex: string, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(hashHex, "hex"), key));
const signJcs = (value: unknown, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(canonicalize(value)), key));

function interleavedRecords(key: KeyObject) {
  const intent = { amount: "1.00", currency: "EUR", payee: { type: "domain", value: "example.org" }, purpose: "software", rail: "mollie" };
  const ih = intentHash(intent);
  const plan: [string, number, string][] = [["A", 1, "A1"], ["B", 1, "B1"], ["A", 2, "A2"], ["B", 2, "B2"], ["A", 3, "A3"]];
  const records: any[] = [];
  let prev = GENESIS;
  const mprev: Record<string, string> = { A: GENESIS, B: GENESIS };
  plan.forEach(([mandate, seq, id], i) => {
    const r: any = {
      id, kind: "pay", refId: null, mandateId: mandate, agentId: null,
      principalId: "did:web:example.org", intent, intentHash: ih,
      decision: "allow", reasons: ["OK"], stepUp: null,
      gateState: { now: `2026-12-09T10:00:0${i}.000Z` },
      rail: "mollie", railRef: null, railStatus: null,
      amount: "1.00", currency: "EUR", payee: intent.payee,
      createdAt: `2026-12-09T10:00:0${i}.500Z`,
      prevHash: prev, v: 2, mandateSeq: seq, mandatePrevHash: mprev[mandate],
      agentName: "synthetic",
    };
    r.hash = recordHash(r);
    r.signature = signHash(r.hash, key);
    prev = r.hash;
    mprev[mandate] = r.hash;
    records.push(r);
  });
  return records;
}

function signedExport(records: unknown[], key: KeyObject, did: string) {
  const doc: any = {
    format: "nachweis/v1", exportedAt: "2026-12-09T10:05:00.000Z", subject: "session", records, server: did,
  };
  doc.proof = { type: "Ed25519Canonical", verificationMethod: did, signature: signJcs(doc, key) };
  return doc;
}

function sessionAExport() {
  const { privateKey, did } = throwawayKey();
  const records = interleavedRecords(privateKey);
  return { doc: signedExport(records.filter((r) => r.mandateId === "A"), privateKey, did), privateKey, did };
}

function resign(doc: any, key: KeyObject, index: number) {
  const rec = doc.records[index];
  rec.hash = recordHash(rec);
  rec.signature = signHash(rec.hash, key);
  const { proof, ...body } = doc;
  doc.proof.signature = signJcs(body, key);
}

function runCli(file: string, did: string, json = false) {
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const args = ["--import", "tsx", cli, file, "--server-key", did];
  if (json) args.push("--json");
  return spawnSync(process.execPath, args, { encoding: "utf8" });
}

test("interleaved session export is qualified verified", () => {
  const { doc, did } = sessionAExport();
  const r = verifyNachweis(doc, { serverKey: did });
  assert.equal(r.ok, true);
  assert.equal(r.exportProof, "OK");
  assert.equal(r.verdict, "verified_session");
  assert.equal(r.globalLinksNotCheckable, 2);
  assert.equal(r.records[0].link, "OK (genesis)");
  assert.match(String(r.records[1].link), /^GAP/);
  assert.match(String(r.records[2].link), /^GAP/);
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
    assert.match(String(rec.mandateLink), /^OK/);
    assert.equal(rec.intentHash, "OK");
  }
  assert.equal(verdictLine(r), "VERIFIED (session chain; 2 global links not checkable in this export)");
  assert.equal(verdictLine({ ok: true, verdict: "verified_session", globalLinksNotCheckable: 1 }), "VERIFIED (session chain; 1 global link not checkable in this export)");
  const dir = mkdtempSync(join(tmpdir(), "nachweis-"));
  const path = join(dir, "session-a.json");
  writeFileSync(path, JSON.stringify(doc));
  const text = runCli(path, did);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED (session chain; 2 global links not checkable in this export)");
  assert.match(text.stdout, /link=GAP/);
  const jsonOut = runCli(path, did, true);
  assert.equal(jsonOut.status, 0, jsonOut.stderr);
  const report = JSON.parse(jsonOut.stdout);
  assert.equal(report.verdict, "verified_session");
  assert.equal(report.globalLinksNotCheckable, 2);
  assert.equal(report.ok, true);
});

test("tampered record in a gapped export fails", () => {
  const { doc, did } = sessionAExport();
  doc.records[1].amount = "9.99";
  const r = verifyNachweis(doc, { serverKey: did });
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
  assert.equal(r.records[1].hash, "FAIL");
});

test("broken mandate link in a gapped export fails", () => {
  const { doc, privateKey, did } = sessionAExport();
  doc.records[2].mandatePrevHash = "f".repeat(64);
  resign(doc, privateKey, 2);
  const r = verifyNachweis(doc, { serverKey: did });
  assert.equal(r.records[2].hash, "OK");
  assert.equal(r.records[2].signature, "OK");
  assert.equal(r.records[2].mandateLink, "FAIL");
  assert.equal(r.records[2].link, "FAIL");
  assert.equal(r.exportProof, "OK");
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
});

test("prevHash that names a record in the export but not the predecessor fails", () => {
  const { doc, privateKey, did } = sessionAExport();
  doc.records[2].prevHash = doc.records[0].hash;
  resign(doc, privateKey, 2);
  const r = verifyNachweis(doc, { serverKey: did });
  assert.equal(r.records[2].hash, "OK");
  assert.equal(r.records[2].signature, "OK");
  assert.match(String(r.records[2].mandateLink), /^OK/);
  assert.equal(r.records[2].link, "FAIL");
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
});

test("contiguous export of both interleaved sessions stays verified", () => {
  const { privateKey, did } = throwawayKey();
  const doc = signedExport(interleavedRecords(privateKey), privateKey, did);
  const r = verifyNachweis(doc, { serverKey: did });
  assert.equal(r.ok, true);
  assert.equal(r.verdict, "verified");
  assert.equal(r.globalLinksNotCheckable, 0);
  assert.equal(r.records[0].link, "OK (genesis)");
  for (const rec of r.records.slice(1)) {
    assert.equal(rec.link, "OK");
    assert.match(String(rec.mandateLink), /^OK/);
  }
  assert.equal(verdictLine(r), "VERIFIED");
  const dir = mkdtempSync(join(tmpdir(), "nachweis-"));
  const path = join(dir, "full.json");
  writeFileSync(path, JSON.stringify(doc));
  const text = runCli(path, did);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

// §2.4 / §3.8. Receipt time on a revocation, and the revocation sequence read at
// submission on an execution. Old records omit the keys. LAG is the recorded
// ordering when a revocation was received before that read and is not in it.

const LAG =
  "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02.000Z " +
  "is before readAt 2026-04-01T10:00:04.000Z and above revocationSeq 0)";
const EQUAL_LAG =
  "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02.000Z " +
  "equals readAt 2026-04-01T10:00:02.000Z and is above revocationSeq 0)";
const NOT_COMPARED =
  "NOT_COMPARED (revocation M1-REVOKE omits receivedAt and revocationSeq)";

test("exports written before the receipt fields have no revocation-read check", () => {
  const names = [...REAL, "synthetic-chain.json", "synthetic-parent-revocation.json", "synthetic-rotation.json"];
  for (const name of names) {
    const d = fx(name);
    const r = verifyNachweis(d, { serverKey: d.server ?? SERVER });
    assert.equal(r.revocationReadsLagging, 0, name);
    for (const rec of r.records) {
      assert.equal(rec.revocation, undefined, name);
      assert.equal(rec.revocationRead, undefined, name);
    }
  }
});

function gapRecords(): any[] {
  const payee = { type: "domain", value: "example.org" };
  const allow = {
    id: "M1-ALLOW", kind: "pay", refId: null, mandateId: "M1", agentId: null,
    principalId: "did:web:example.org", intent: null, intentHash: null,
    decision: "allow", reasons: ["OK"], stepUp: null,
    gateState: { now: "2026-04-01T10:00:00.000Z", revocationBit: false },
    rail: "mollie", railRef: null, railStatus: null,
    amount: "9.00", currency: "EUR", payee,
    createdAt: "2026-04-01T10:00:00.500Z", v: 2, agentName: "synthetic",
  };
  const revocation = {
    id: "M1-REVOKE", kind: "revocation", refId: null, mandateId: "M1", agentId: null,
    principalId: "did:web:example.org", intent: null, intentHash: null,
    decision: null, reasons: [], stepUp: null, gateState: null,
    rail: null, railRef: null, railStatus: null,
    amount: null, currency: null, payee: null,
    createdAt: "2026-04-01T10:00:02.500Z", v: 2, agentName: null,
    requestedBy: "did:web:example.org",
    receivedAt: "2026-04-01T10:00:02.000Z",
    receivedAtClock: "operator",
    revocationSeq: 1,
  };
  const execution = {
    id: "M1-EXEC", kind: "execution", refId: "M1-ALLOW", mandateId: "M1", agentId: null,
    principalId: "did:web:example.org", intent: null, intentHash: null,
    decision: null, reasons: [], stepUp: null, gateState: null,
    rail: "mollie", railRef: "tr_gap_1", railStatus: null,
    amount: "9.00", currency: "EUR", payee,
    createdAt: "2026-04-01T10:00:05.500Z", v: 2, agentName: "synthetic",
    statusAtSubmission: { readAt: "2026-04-01T10:00:04.000Z", revocationSeq: 0 },
  };
  return [allow, revocation, execution];
}

function chainExport(records: any[], key: KeyObject, did: string) {
  let prev: string | undefined;
  const last = new Map<string, any>();
  records.forEach((rec, i) => {
    rec.prevHash = i === 0 ? GENESIS : prev;
    if (rec.v === 2 && typeof rec.mandateId === "string") {
      const prior = last.get(rec.mandateId);
      if (!prior) {
        rec.mandateSeq = 1;
        rec.mandatePrevHash = GENESIS;
      } else {
        rec.mandateSeq = prior.mandateSeq + 1;
        rec.mandatePrevHash = prior.hash;
      }
    }
    rec.hash = recordHash(rec);
    rec.signature = signHash(rec.hash, key);
    prev = rec.hash;
    if (rec.v === 2 && typeof rec.mandateId === "string") last.set(rec.mandateId, rec);
  });
  return signedExport(records, key, did);
}

function verifyGap(tweaks?: (records: any[]) => void) {
  const { privateKey, did } = throwawayKey();
  const records = gapRecords();
  tweaks?.(records);
  return verifyNachweis(chainExport(records, privateKey, did), { serverKey: did });
}

const kinds = (report: { records: any[] }, kind: string) => report.records.filter((rec) => rec.kind === kind);

test("revocation between allow and execution is revocationRead=LAG", () => {
  const d = fx("synthetic-revocation-gap.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.verdict, "verified");
  assert.equal(r.revocationReadsLagging, 1);
  assert.equal(r.records[0].revocation, undefined);
  assert.equal(r.records[0].revocationRead, undefined);
  assert.equal(r.records[1].revocation, "OK");
  assert.equal(r.records[2].revocationRead, LAG);
  assert.equal(r.records[0].agentSignature, "OK");
  assert.equal(r.records[2].agentSignature, "OK");
  assert.equal(r.records[1].agentSignature, undefined);
  const [allow, revocation, execution] = d.records;
  for (const key of ["requestedBy", "receivedAt", "receivedAtClock", "revocationSeq", "statusAtSubmission"]) {
    assert.equal(allow[key], undefined);
  }
  assert.equal(allow.decision, "allow");
  assert.equal(allow.kind, "pay");
  assert.equal(revocation.kind, "revocation");
  assert.equal(revocation.requestedBy, "did:web:example.org");
  assert.equal(revocation.receivedAtClock, "operator");
  assert.equal(revocation.revocationSeq, 1);
  assert.ok(revocation.receivedAt < revocation.createdAt);
  assert.equal(execution.kind, "execution");
  assert.equal(execution.refId, allow.id);
  assert.deepEqual(execution.statusAtSubmission, { readAt: "2026-04-01T10:00:04.000Z", revocationSeq: 0 });
  assert.equal(allow.mandateId, revocation.mandateId);
  assert.equal(revocation.mandateId, execution.mandateId);
  assert.ok(allow.createdAt < revocation.receivedAt);
  assert.ok(revocation.receivedAt < execution.statusAtSubmission.readAt);
  assert.ok(execution.statusAtSubmission.readAt < execution.createdAt);
  assert.equal(verdictLine(r), "VERIFIED (1 revocation read lags a revocation received earlier)");
  const dir = mkdtempSync(join(tmpdir(), "nachweis-"));
  const path = join(dir, "gap.json");
  writeFileSync(path, JSON.stringify(d));
  const text = runCli(path, d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /revocationRead=LAG/);
  assert.match(text.stdout, /revocation=OK/);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED (1 revocation read lags a revocation received earlier)");
  const jsonOut = runCli(path, d.server, true);
  assert.equal(jsonOut.status, 0, jsonOut.stderr);
  const report = JSON.parse(jsonOut.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.revocationReadsLagging, 1);
  assert.equal(report.records[2].revocationRead, LAG);
});

test("equal instants are LAG by revocationSeq, and a revocation without timing is NOT_COMPARED", () => {
  const equal = fx("synthetic-revocation-equal-seq.json");
  const eq = verifyNachweis(equal, { serverKey: equal.server });
  assert.equal(eq.ok, true, JSON.stringify(eq, null, 2));
  assert.equal(eq.verdict, "verified");
  assert.equal(eq.revocationReadsLagging, 1);
  assert.equal(eq.records[1].revocation, "OK");
  assert.equal(eq.records[2].revocationRead, EQUAL_LAG);
  assert.equal(equal.records[1].receivedAt, equal.records[2].statusAtSubmission.readAt);
  assert.ok(equal.records[1].receivedAt <= equal.records[1].createdAt);
  assert.equal(verdictLine(eq), "VERIFIED (1 revocation read lags a revocation received earlier)");
  const dir = mkdtempSync(join(tmpdir(), "nachweis-"));
  const equalPath = join(dir, "equal.json");
  writeFileSync(equalPath, JSON.stringify(equal));
  const equalText = runCli(equalPath, equal.server);
  assert.equal(equalText.status, 0, equalText.stderr);
  assert.match(equalText.stdout, /revocationRead=LAG/);
  assert.equal(equalText.stdout.trim().split("\n").at(-1), "VERIFIED (1 revocation read lags a revocation received earlier)");

  const missing = fx("synthetic-revocation-not-compared.json");
  const nc = verifyNachweis(missing, { serverKey: missing.server });
  assert.equal(nc.ok, true, JSON.stringify(nc, null, 2));
  assert.equal(nc.verdict, "verified");
  assert.equal(nc.revocationReadsLagging, 0);
  assert.equal(nc.records[1].revocation, "OK");
  assert.equal(missing.records[1].requestedBy, "did:web:example.org");
  assert.equal(missing.records[1].receivedAt, undefined);
  assert.equal(missing.records[1].revocationSeq, undefined);
  assert.equal(nc.records[2].revocationRead, NOT_COMPARED);
  assert.equal(verdictLine(nc), "VERIFIED");
  const missingPath = join(dir, "not-compared.json");
  writeFileSync(missingPath, JSON.stringify(missing));
  const missingText = runCli(missingPath, missing.server);
  assert.equal(missingText.status, 0, missingText.stderr);
  assert.match(missingText.stdout, /revocationRead=NOT_COMPARED/);
  assert.equal(missingText.stdout.trim().split("\n").at(-1), "VERIFIED");
  const jsonOut = runCli(missingPath, missing.server, true);
  assert.equal(jsonOut.status, 0, jsonOut.stderr);
  const report = JSON.parse(jsonOut.stdout);
  assert.equal(report.records[2].revocationRead, NOT_COMPARED);
  assert.equal(report.revocationReadsLagging, 0);
});

test("revocationRead LAG follows recorded instants, not the time strings", () => {
  const reflected = verifyGap((rs) => { rs[2].statusAtSubmission.revocationSeq = 1; });
  assert.equal(reflected.ok, true);
  assert.equal(reflected.records[2].revocationRead, "OK");
  assert.equal(reflected.revocationReadsLagging, 0);
  assert.equal(reflected.verdict, "verified");
  assert.equal(verdictLine(reflected), "VERIFIED");

  const after = verifyGap((rs) => { rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:01.000Z"; });
  assert.equal(after.ok, true);
  assert.equal(after.records[2].revocationRead, "OK");

  const same = verifyGap((rs) => { rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:02.000Z"; });
  assert.equal(same.ok, true);
  assert.equal(same.records[2].revocationRead, EQUAL_LAG);
  assert.equal(same.revocationReadsLagging, 1);

  const equalOffset = verifyGap((rs) => {
    rs[1].receivedAt = "2026-04-01T10:00:04.000+00:00";
    rs[1].createdAt = "2026-04-01T10:00:04.500Z";
    rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:04.000Z";
  });
  assert.equal(equalOffset.ok, true);
  assert.equal(
    equalOffset.records[2].revocationRead,
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:04.000+00:00 " +
      "equals readAt 2026-04-01T10:00:04.000Z and is above revocationSeq 0)",
  );

  // 09:00 at UTC-2 is 11:00Z, after the 10:00Z read. String order would say otherwise.
  const laterInUtc = verifyGap((rs) => {
    rs[1].receivedAt = "2026-04-01T09:00:00.000-02:00";
    rs[1].createdAt = "2026-04-01T11:00:01.000Z";
  });
  assert.equal(laterInUtc.ok, true);
  assert.equal(laterInUtc.records[2].revocationRead, "OK");

  // 12:00 at UTC+2 is 10:00:02Z, before the 10:00:04Z read.
  const actuallyEarlier = verifyGap((rs) => { rs[1].receivedAt = "2026-04-01T12:00:02.000+02:00"; });
  assert.equal(actuallyEarlier.ok, true);
  assert.match(String(actuallyEarlier.records[2].revocationRead), /^LAG/);

  const leap = verifyGap((rs) => {
    rs[1].receivedAt = "2024-02-29T00:00:00.000Z";
    rs[1].createdAt = "2024-03-01T00:00:00.000Z";
    rs[2].statusAtSubmission.readAt = "2024-03-01T00:00:00.000Z";
  });
  assert.match(String(leap.records[2].revocationRead), /^LAG/);

  const afterLeap = verifyGap((rs) => {
    rs[1].receivedAt = "2024-03-01T00:00:00.000Z";
    rs[1].createdAt = "2024-03-01T00:00:01.000Z";
    rs[2].statusAtSubmission.readAt = "2024-02-29T00:00:00.000Z";
  });
  assert.equal(afterLeap.records[2].revocationRead, "OK");

  const other = verifyGap((rs) => { rs[2].mandateId = "M2"; });
  assert.equal(other.ok, true);
  assert.equal(other.records[2].revocationRead, "OK");

  const defaultClock = verifyGap((rs) => { delete rs[1].receivedAtClock; });
  assert.equal(defaultClock.ok, true);
  assert.equal(defaultClock.records[1].revocation, "OK");
  assert.equal(defaultClock.records[2].revocationRead, LAG);

  const partial = verifyGap((rs) => {
    delete rs[1].receivedAt;
    delete rs[1].receivedAtClock;
    delete rs[1].revocationSeq;
  });
  assert.equal(partial.ok, true);
  assert.equal(partial.records[1].revocation, "OK");
  assert.equal(partial.records[2].revocationRead, NOT_COMPARED);
  assert.equal(partial.revocationReadsLagging, 0);
  assert.equal(verdictLine(partial), "VERIFIED");

  const omitted = verifyGap((rs) => {
    for (const key of ["requestedBy", "receivedAt", "receivedAtClock", "revocationSeq"]) delete rs[1][key];
    delete rs[2].statusAtSubmission;
  });
  assert.equal(omitted.ok, true);
  assert.equal(omitted.verdict, "verified");
  assert.equal(omitted.revocationReadsLagging, 0);
  assert.equal(omitted.records[1].revocation, undefined);
  assert.equal(omitted.records[2].revocationRead, undefined);
  assert.equal(verdictLine(omitted), "VERIFIED");

  const named = verifyGap((rs) => {
    const extra = structuredClone(rs[1]);
    extra.id = "M1-AAA";
    extra.revocationSeq = 2;
    extra.receivedAt = "2026-04-01T10:00:01.500Z";
    rs.splice(2, 0, extra);
  });
  assert.equal(named.ok, true);
  assert.equal(named.revocationReadsLagging, 1);
  assert.equal(kinds(named, "execution")[0].revocationRead, LAG);

  const both = verifyGap((rs) => {
    const extra = structuredClone(rs[2]);
    extra.id = "M1-EXEC-2";
    rs.push(extra);
  });
  assert.equal(both.ok, true);
  assert.equal(both.revocationReadsLagging, 2);
  assert.ok(kinds(both, "execution").every((rec) => rec.revocationRead === LAG));
  assert.equal(verdictLine(both), "VERIFIED (2 revocation reads lag a revocation received earlier)");
});

test("equal timestamps use revocationSeq, and a revocation that cannot be ordered is NOT_COMPARED", () => {
  const included = verifyGap((rs) => {
    rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:02.000Z";
    rs[2].statusAtSubmission.revocationSeq = 1;
  });
  assert.equal(included.ok, true);
  assert.equal(included.records[2].revocationRead, "OK");
  assert.equal(included.revocationReadsLagging, 0);

  const ahead = verifyGap((rs) => {
    rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:02.000Z";
    rs[2].statusAtSubmission.revocationSeq = 2;
  });
  assert.equal(ahead.records[2].revocationRead, "OK");

  const second = verifyGap((rs) => {
    rs[1].receivedAt = "2026-04-01T10:00:02Z";
    rs[1].createdAt = "2026-04-01T10:00:03Z";
    rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:02Z";
  });
  assert.equal(
    second.records[2].revocationRead,
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02Z " +
      "equals readAt 2026-04-01T10:00:02Z and is above revocationSeq 0)",
  );

  // The smallest sequence is the one named, even when a later sequence is strictly earlier.
  const tie = verifyGap((rs) => {
    rs[2].statusAtSubmission.readAt = "2026-04-01T10:00:02.000Z";
    const extra = structuredClone(rs[1]);
    extra.id = "M1-AAA";
    extra.revocationSeq = 2;
    extra.receivedAt = "2026-04-01T10:00:01.000Z";
    extra.createdAt = "2026-04-01T10:00:01.500Z";
    rs.splice(2, 0, extra);
  });
  assert.equal(kinds(tie, "execution")[0].revocationRead, EQUAL_LAG);

  const noTime = verifyGap((rs) => { delete rs[1].receivedAt; });
  assert.equal(noTime.ok, true);
  assert.equal(noTime.records[1].revocation, "OK");
  assert.equal(noTime.records[2].revocationRead, "NOT_COMPARED (revocation M1-REVOKE omits receivedAt)");
  assert.equal(noTime.revocationReadsLagging, 0);
  assert.equal(verdictLine(noTime), "VERIFIED");

  const noSeq = verifyGap((rs) => { delete rs[1].revocationSeq; });
  assert.equal(noSeq.records[1].revocation, "OK");
  assert.equal(noSeq.records[2].revocationRead, "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)");

  const bare = verifyGap((rs) => {
    for (const key of ["requestedBy", "receivedAt", "receivedAtClock", "revocationSeq"]) delete rs[1][key];
  });
  assert.equal(bare.ok, true);
  assert.equal(bare.records[1].revocation, undefined);
  assert.equal(bare.records[2].revocationRead, NOT_COMPARED);
  assert.equal(verdictLine(bare), "VERIFIED");

  const unnamed = verifyGap((rs) => {
    rs[1].id = null;
    delete rs[1].receivedAt;
    delete rs[1].revocationSeq;
  });
  assert.equal(unnamed.records[2].revocationRead, "NOT_COMPARED (revocation ? omits receivedAt and revocationSeq)");

  const pick = verifyGap((rs) => {
    delete rs[1].receivedAt;
    delete rs[1].receivedAtClock;
    const extra = structuredClone(rs[1]);
    extra.id = "M1-AAA";
    extra.receivedAt = "2026-04-01T10:00:02.000Z";
    extra.receivedAtClock = "operator";
    delete extra.revocationSeq;
    rs.splice(1, 0, extra);
  });
  assert.equal(kinds(pick, "execution")[0].revocationRead, "NOT_COMPARED (revocation M1-AAA omits revocationSeq)");

  // A lag is reported even when another same-mandate revocation cannot be ordered.
  const lagAndBare = verifyGap((rs) => {
    const extra = structuredClone(rs[1]);
    extra.id = "M1-BARE";
    delete extra.receivedAt;
    delete extra.receivedAtClock;
    delete extra.revocationSeq;
    rs.splice(2, 0, extra);
  });
  assert.equal(kinds(lagAndBare, "execution")[0].revocationRead, LAG);
  assert.equal(lagAndBare.revocationReadsLagging, 1);

  // A comparable revocation that does not lag does not hide one that cannot be ordered.
  const reflectedAndBare = verifyGap((rs) => {
    rs[2].statusAtSubmission.revocationSeq = 1;
    const extra = structuredClone(rs[1]);
    extra.id = "M1-BARE";
    delete extra.receivedAt;
    delete extra.receivedAtClock;
    delete extra.revocationSeq;
    rs.splice(2, 0, extra);
  });
  assert.equal(
    kinds(reflectedAndBare, "execution")[0].revocationRead,
    "NOT_COMPARED (revocation M1-BARE omits receivedAt and revocationSeq)",
  );
  assert.equal(reflectedAndBare.revocationReadsLagging, 0);
  assert.equal(verdictLine(reflectedAndBare), "VERIFIED");

  // No revocation record in the export: the read stays OK.
  const none = verifyGap((rs) => { rs.splice(1, 1); });
  assert.equal(none.ok, true);
  assert.equal(kinds(none, "execution")[0].revocationRead, "OK");
  assert.equal(none.revocationReadsLagging, 0);
  assert.equal(verdictLine(none), "VERIFIED");

  // A parent (different mandate) is not compared, even when it omits the timing fields.
  const parent = verifyGap((rs) => {
    rs[1].mandateId = "PARENT";
    delete rs[1].receivedAt;
    delete rs[1].revocationSeq;
  });
  assert.equal(parent.ok, true);
  assert.equal(parent.records[2].revocationRead, "OK");

  // receivedAt may equal the revocation record's createdAt. The execution's createdAt is not compared with readAt.
  const writtenWithReceipt = verifyGap((rs) => { rs[1].receivedAt = rs[1].createdAt; });
  assert.equal(writtenWithReceipt.records[1].revocation, "OK");
  assert.match(String(writtenWithReceipt.records[2].revocationRead), /^LAG /);

  const writtenBeforeRead = verifyGap((rs) => {
    rs[2].createdAt = "2026-04-01T10:00:03.000Z";
    rs[2].statusAtSubmission.revocationSeq = 1;
  });
  assert.equal(writtenBeforeRead.ok, true);
  assert.equal(writtenBeforeRead.records[2].revocationRead, "OK");
  assert.equal(writtenBeforeRead.records[1].revocation, "OK");
});

test("revocation receipt fields must be well-formed, and a bad field stays signed", () => {
  function assertFail(tweaks: (records: any[]) => void, text: string, on: "revocation" | "execution" = "revocation") {
    const r = verifyGap(tweaks);
    assert.equal(r.ok, false);
    assert.equal(r.verdict, "not_verified");
    assert.equal(verdictLine(r), "NOT VERIFIED");
    for (const rec of kinds(r, on)) {
      assert.equal(rec.hash, "OK");
      assert.equal(rec.signature, "OK");
      assert.equal(on === "revocation" ? rec.revocation : rec.revocationRead, text);
    }
    if (on === "revocation") assert.equal(kinds(r, "execution")[0].revocationRead, "OK");
  }

  assertFail((rs) => { rs[1].receivedAtClock = "requester"; }, 'FAIL (receivedAtClock must be "operator")');
  assertFail((rs) => { rs[1].receivedAt = "2026-04-01T10:00:03.000Z"; }, "FAIL (receivedAt is after createdAt)");
  assertFail((rs) => { rs[1].receivedAt = "2026-13-01T00:00:00.000Z"; }, "FAIL (receivedAt is not an ISO 8601 time with an offset)");
  assertFail((rs) => { rs[1].receivedAt = "2023-02-29T00:00:00.000Z"; }, "FAIL (receivedAt is not an ISO 8601 time with an offset)");
  assertFail((rs) => { rs[1].revocationSeq = true; }, "FAIL (revocationSeq must be an integer >= 1)");
  assertFail((rs) => { rs[1].requestedBy = ""; }, "FAIL (requestedBy must be a non-empty string)");
  assertFail((rs) => { rs[1].requestedBy = "did:web:example.org\n"; }, "FAIL (requestedBy must be a non-empty string)");
  assertFail((rs) => { delete rs[2].statusAtSubmission.readAt; }, "FAIL (statusAtSubmission needs readAt and revocationSeq)", "execution");
  assertFail((rs) => { rs[2].statusAtSubmission = []; }, "FAIL (statusAtSubmission must be an object)", "execution");

  const dup = verifyGap((rs) => {
    const extra = structuredClone(rs[1]);
    extra.id = "M1-REVOKE-2";
    rs.splice(2, 0, extra);
  });
  assert.equal(dup.ok, false);
  assert.ok(kinds(dup, "revocation").every((rec) => rec.revocation === "FAIL (duplicate revocationSeq for this mandate)"));
  assert.equal(kinds(dup, "execution")[0].revocationRead, "OK");
});

test("statusAtSubmission and receivedAt are covered by the record hash", () => {
  const stripped = fx("synthetic-revocation-gap.json");
  delete stripped.records[2].statusAtSubmission;
  const r = verifyNachweis(stripped, { serverKey: stripped.server });
  assert.equal(r.records[2].hash, "FAIL");
  assert.equal(r.records[2].signature, "OK");
  assert.equal(r.records[2].revocationRead, undefined);
  assert.equal(r.ok, false);

  const dropped = fx("synthetic-revocation-gap.json");
  delete dropped.records[1].receivedAt;
  const gone = verifyNachweis(dropped, { serverKey: dropped.server });
  assert.equal(gone.records[1].hash, "FAIL");
  assert.equal(gone.ok, false);
  assert.equal(gone.records[2].revocationRead, "NOT_COMPARED (revocation M1-REVOKE omits receivedAt)");
});

test("verdict line qualifies a revocation read that lags", () => {
  assert.equal(
    verdictLine({ ok: true, verdict: "verified", revocationReadsLagging: 1 }),
    "VERIFIED (1 revocation read lags a revocation received earlier)",
  );
  assert.equal(
    verdictLine({ ok: true, verdict: "verified_session", globalLinksNotCheckable: 2, revocationReadsLagging: 1 }),
    "VERIFIED (session chain; 2 global links not checkable in this export; 1 revocation read lags a revocation received earlier)",
  );
  assert.equal(verdictLine({ ok: false, verdict: "not_verified", revocationReadsLagging: 1 }), "NOT VERIFIED");
});
