// Regenerates the cross-WG interoperability fixtures under fixtures/interop/.
// None of this is production data: every key is a deterministic throwaway
// derived from a labeled seed. Production keys are never used.
//
//   fixtures/interop/ap2-trucehq-ambiguous-description/
//   fixtures/interop/ap2-393-review-binding/
//   fixtures/interop/ossf-66-signed-refusal-replay/
//   fixtures/interop/ossf-61-revocation-tie/
//   fixtures/interop/acp-343-approved-state-binding/
//   fixtures/interop/acp-340-evidence-links/
//   fixtures/interop/x402-4116-signed-delivery-receipt/
//   fixtures/interop/agentkit-1748-baseguard402-preflight-binding/
//
// verify-*.json files are the TypeScript CLI --json reports, written after
// the bundles. Python reports the same fields with a different key order.
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, recordHash, intentHash, GENESIS } from "../src/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const INTEROP = join(ROOT, "fixtures/interop");
const CLI = join(ROOT, "verifier/typescript/src/cli.ts");

const b64urlPadded = (b: Uint8Array) => {
  const s = Buffer.from(b).toString("base64url");
  return s + "=".repeat((4 - (s.length % 4)) % 4);
};
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const b58 = (b: Uint8Array) => {
  let n = BigInt("0x" + Buffer.from(b).toString("hex"));
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  let pad = 0;
  for (const byte of b) { if (byte === 0) pad++; else break; }
  return "1".repeat(pad) + s;
};

/** Deterministic Ed25519 throwaway. The seed label is not a production secret. */
function testKey(label: string): { privateKey: KeyObject; did: string; seedLabel: string } {
  const seed = createHash("sha256").update(`prokura-verify/fixtures/interop TEST KEY — not production: ${label}`).digest();
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  return { privateKey, did: "did:key:z" + b58(Buffer.concat([Buffer.from([0xed, 0x01]), raw])), seedLabel: label };
}

const signJcs = (value: unknown, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(canonicalize(value)), key));
const signHash = (hashHex: string, key: KeyObject) => b64urlPadded(sign(null, Buffer.from(hashHex, "hex"), key));

function writeJson(path: string, value: unknown) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}

function signExport(body: Record<string, unknown>, server: { privateKey: KeyObject; did: string }) {
  return {
    ...body,
    proof: { type: "Ed25519Canonical", verificationMethod: server.did, signature: signJcs(body, server.privateKey) },
  };
}

function credential(opts: {
  mandateId: string;
  agentDid: string;
  principal: string;
  currency: string;
  capPerTx: string;
  fourEyesAbove: string;
  payee: { type: string; value: string; name?: string };
  purposes: string[];
  validFrom: string;
  validUntil: string;
}) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://prokura.network/ns/v1"],
    id: `urn:ulid:${opts.mandateId}`,
    type: ["VerifiableCredential", "AgentAuthorityCredential"],
    issuer: opts.principal,
    validFrom: opts.validFrom,
    validUntil: opts.validUntil,
    credentialSubject: {
      id: opts.agentDid,
      principal: { id: opts.principal, legalName: "interop test principal" },
      grantedBy: { name: "interop test", method: "demo-unsigned" },
      scope: {
        currency: opts.currency,
        capPerTx: opts.capPerTx,
        capPeriod: { amount: "500.00", period: "P1D" },
        fourEyesAbove: opts.fourEyesAbove,
        payees: [opts.payee],
        rails: ["mollie"],
        purposes: opts.purposes,
      },
      delegation: { subDelegate: false, maxDepth: 0, parent: null },
      evidence: { retainDays: 3650, exportFormat: "nachweis/v1" },
    },
  };
}

function gateState(now: string) {
  return {
    now,
    spentThisPeriod: "0.00",
    seenInvoiceHashes: [] as string[],
    seenNonces: [] as string[],
    revocationBit: false,
    credentialProofValid: true,
    stepUpApproved: false,
  };
}

function signedIntent(unsigned: Record<string, unknown>, agent: { privateKey: KeyObject }) {
  return { ...unsigned, agentSignature: signJcs(unsigned, agent.privateKey) };
}

function finishRecord(record: any, server: { privateKey: KeyObject }) {
  record.hash = recordHash(record);
  record.signature = signHash(record.hash, server.privateKey);
  return record;
}

function runCliJson(file: string, serverKey: string): string {
  const r = spawnSync(process.execPath, ["--import", "tsx", CLI, file, "--server-key", serverKey, "--json"], {
    encoding: "utf8",
    cwd: join(ROOT, "verifier/typescript"),
  });
  if (r.error) throw r.error;
  if (r.status !== 0 && r.status !== 1) {
    throw new Error(`cli failed (${r.status}): ${r.stderr}`);
  }
  return r.stdout;
}

function writeVerify(bundlePath: string, verifyPath: string, serverKey: string) {
  writeFileSync(verifyPath, runCliJson(bundlePath, serverKey));
}

// --- 1. AP2 #393 / TruceHQ ambiguous description --------------------------------

function writeAp2() {
  const dir = join(INTEROP, "ap2-trucehq-ambiguous-description");
  const server = testKey("ap2-trucehq-ambiguous-description/server");
  const agent = testKey("ap2-trucehq-ambiguous-description/agent");
  const mandateId = "01INTEROPAP2TRUCEHQ000001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shoes.example", name: "Example Shoes" };
  const description = "running shoes, size 42, not white, under $120";
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "95.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: { description, item: "cream running shoes, size 42" },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ap2-trucehq-allow-nonce01",
    createdAt: "2026-12-21T08:00:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const record: any = {
    id: "01INTEROPAP2TRUCEHQALLOW1",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: "allow",
    reasons: ["OK"],
    stepUp: null,
    gateState: gateState("2026-12-21T08:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "95.00",
    currency: "USD",
    payee,
    createdAt: "2026-12-21T08:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ap2-agent",
  };
  finishRecord(record, server);
  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ap2-trucehq-ambiguous-description/server and /agent. Gate decision allow for a 95.00 USD cream item under a 120.00 USD cap. reference.description holds the user's words. The offline verifier checks integrity and signatures only; it does not interpret cream versus not white (docs/nachweis-format.md §7).",
    exportedAt: "2026-12-21T08:00:01.000Z",
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-21T07:00:00.000Z", validUntil: "2026-12-21T09:00:00.000Z",
    }),
    server: server.did,
  };
  const allowPath = join(dir, "bundle-allow.json");
  writeJson(allowPath, signExport(body, server));

  const tampered = JSON.parse(JSON.stringify(signExport(body, server)));
  tampered.records[0].intent.reference.description = "running shoes, size 42, white or cream, under $120";
  const tamperedPath = join(dir, "bundle-tampered-description.json");
  writeJson(tamperedPath, tampered);

  writeVerify(allowPath, join(dir, "verify-allow.json"), server.did);
  writeVerify(tamperedPath, join(dir, "verify-tampered-description.json"), server.did);
  console.log("wrote AP2/TruceHQ vectors", server.did);
}

// --- 1b. AP2 #393 review_binding / German-terms drift ---------------------------

const REVIEW_SUMMARY_EN_US = [
  "Review purchase",
  "",
  "Item: Field notebook",
  "Payee: Example Shop (shop.example)",
  "Amount: 24.00 EUR",
  "Returns: 30 Tage Rückgaberecht. Unbenutzte Artikel können innerhalb von 30 Tagen zurückgegeben werden.",
  "",
].join("\n");

const REVIEW_SUMMARY_DE_DE = [
  "Kauf prüfen",
  "",
  "Artikel: Feldnotizbuch",
  "Zahlungsempfänger: Example Shop (shop.example)",
  "Betrag: 24,00 EUR",
  "Rückgabe: 30 Tage Rückgaberecht. Unbenutzte Artikel können innerhalb von 30 Tagen zurückgegeben werden.",
  "",
].join("\n");

function writeAp2ReviewBinding() {
  const dir = join(INTEROP, "ap2-393-review-binding");
  mkdirSync(dir, { recursive: true });
  const summaryPath = join(dir, "rendered-summary.en-US.txt");
  const germanPath = join(dir, "rendered-summary.de-DE.txt");
  writeFileSync(summaryPath, REVIEW_SUMMARY_EN_US);
  writeFileSync(germanPath, REVIEW_SUMMARY_DE_DE);
  const rendered_summary_digest = sha256Prefixed(REVIEW_SUMMARY_EN_US);

  const server = testKey("ap2-393-review-binding/server");
  const agent = testKey("ap2-393-review-binding/agent");
  const mandateId = "01INTEROPAP2REVIEW000001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example", name: "Example Shop" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "24.00",
    currency: "EUR",
    payee,
    purpose: "goods",
    reference: {
      description: "Field notebook with 30-day returns",
      item: "Field notebook",
    },
    review_binding: {
      rendered_summary_digest,
      language_tag: "en-US",
      terms_locale: "de-DE",
    },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ap2-review-bind-nonce01",
    createdAt: "2026-12-22T12:00:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const record: any = {
    id: "01INTEROPAP2REVIEWALLOW1",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: "allow",
    reasons: ["OK"],
    stepUp: null,
    gateState: gateState("2026-12-22T12:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "24.00",
    currency: "EUR",
    payee,
    createdAt: "2026-12-22T12:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ap2-agent",
  };
  finishRecord(record, server);
  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ap2-393-review-binding/server and /agent. Gate decision allow for a 24.00 EUR field notebook under a 50.00 EUR cap. Amount, payee and item match. intent.review_binding commits rendered_summary_digest over the exact UTF-8 bytes of rendered-summary.en-US.txt, with language_tag en-US and terms_locale de-DE. The offline verifier checks integrity and signatures only; it does not interpret locale drift or emit interpretation: disputed (docs/nachweis-format.md §7).",
    exportedAt: "2026-12-22T12:00:01.000Z",
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "EUR", capPerTx: "50.00", fourEyesAbove: "50.00",
      payee, purposes: ["goods"], validFrom: "2026-12-22T11:00:00.000Z", validUntil: "2026-12-22T13:00:00.000Z",
    }),
    server: server.did,
  };
  const allowPath = join(dir, "bundle-allow.json");
  writeJson(allowPath, signExport(body, server));

  const tampered = JSON.parse(JSON.stringify(signExport(body, server)));
  tampered.records[0].intent.review_binding.terms_locale = "en-US";
  const tamperedPath = join(dir, "bundle-tampered-review-binding.json");
  writeJson(tamperedPath, tampered);

  writeVerify(allowPath, join(dir, "verify-allow.json"), server.did);
  writeVerify(tamperedPath, join(dir, "verify-tampered-review-binding.json"), server.did);
  console.log("wrote AP2 #393 review_binding vectors", server.did);
}

// --- 2. OpenSSF #66 signed-refusal replay --------------------------------------

function writeOssf66() {
  const dir = join(INTEROP, "ossf-66-signed-refusal-replay");
  const server = testKey("ossf-66-signed-refusal-replay/server");
  const agent = testKey("ossf-66-signed-refusal-replay/agent");
  const mandateId = "01INTEROPOSSF66REFUSAL0001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example", name: "Example Shop" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "150.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: { description: "interop signed refusal: amount exceeds mandate cap" },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ossf66-refusal-nonce-0001",
    createdAt: "2026-12-21T20:00:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const record: any = {
    id: "01INTEROPOSSF66DENY000001",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: "deny",
    reasons: ["CAP_PER_TX_EXCEEDED"],
    stepUp: null,
    gateState: gateState("2026-12-21T20:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "150.00",
    currency: "USD",
    payee,
    createdAt: "2026-12-21T20:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ossf66-agent",
  };
  finishRecord(record, server);
  const body = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-66-signed-refusal-replay/server and /agent. Signed deny: 150.00 USD exceeds capPerTx 120.00 USD (CAP_PER_TX_EXCEEDED). mandateId, mandateSeq, intent, intentHash, decision and reasons are bound under the record hash and server signature (docs/nachweis-format.md §3.2, §3.5).",
    exportedAt: "2026-12-21T20:00:01.000Z",
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-21T19:00:00.000Z", validUntil: "2026-12-21T21:00:00.000Z",
    }),
    server: server.did,
  };
  const original = signExport(body, server);
  const originalPath = join(dir, "refusal-original.json");
  writeJson(originalPath, original);

  // Replay: same signatures, mutated amount. Hash is recomputed so a rewritten
  // record is presented; the original record signature and export proof stay.
  // intentHash is left as the original digest of the refused 150.00 intent.
  const mutated = JSON.parse(JSON.stringify(original));
  mutated.records[0].intent.amount = "15.00";
  mutated.records[0].amount = "15.00";
  mutated.records[0].hash = recordHash(mutated.records[0]);
  const mutatedPath = join(dir, "refusal-mutated-amount.json");
  writeJson(mutatedPath, mutated);

  // Same-amount / different-payee replay (ossf/ai-ml-security#66, @eshaanjain26):
  // amount and currency stay "150.00" USD; only the payee is rewritten after
  // signing. Hash is recomputed so the replay is not rejected only as a stale
  // hash; the original record signature, intentHash, agentSignature and export
  // proof stay. A verifier that binds amount and mandate but not payee would
  // still accept this file.
  const mutatedPayee = JSON.parse(JSON.stringify(original));
  const otherPayee = { type: "domain", value: "other-shop.example", name: "Other Shop" };
  mutatedPayee.records[0].intent.payee = otherPayee;
  mutatedPayee.records[0].payee = otherPayee;
  mutatedPayee.records[0].hash = recordHash(mutatedPayee.records[0]);
  const mutatedPayeePath = join(dir, "refusal-mutated-payee.json");
  writeJson(mutatedPayeePath, mutatedPayee);

  // Canonicalisation: amounts are decimal strings (format §1, §2.1). "150.0"
  // and "150.00" are different strings. RFC 8785 hashes the string as stored
  // and does not rewrite fraction digits. Hash is recomputed so the replay is
  // not rejected only as a stale hash.
  const mutatedAmountFormat = JSON.parse(JSON.stringify(original));
  mutatedAmountFormat.records[0].intent.amount = "150.0";
  mutatedAmountFormat.records[0].amount = "150.0";
  mutatedAmountFormat.records[0].hash = recordHash(mutatedAmountFormat.records[0]);
  const mutatedAmountFormatPath = join(dir, "refusal-mutated-amount-format.json");
  writeJson(mutatedAmountFormatPath, mutatedAmountFormat);

  // NFC baseline: same deny, payee display name "Café" in NFC (U+00E9). RFC 8785
  // serializes code points as stored and does not apply NFC or NFD. The ASCII
  // original cannot show that difference, so this signed refusal is the pair
  // for the NFD replay.
  const nfcPayee = { type: "domain", value: "shop.example", name: "Caf\u00e9" };
  const nfcUnsigned = {
    mandateId,
    agentId: agent.did,
    amount: "150.00",
    currency: "USD",
    payee: nfcPayee,
    purpose: "goods",
    reference: { description: "interop signed refusal: amount exceeds mandate cap" },
    rail: "mollie",
    protocol: "ap2",
    nonce: "ossf66-refusal-nfc-nonce01",
    createdAt: "2026-12-21T20:00:00.000Z",
  };
  const nfcIntent = signedIntent(nfcUnsigned, agent);
  const nfcRecord: any = {
    id: "01INTEROPOSSF66DENYNFC001",
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId,
    agentId: agent.did,
    principalId: principal,
    intent: nfcIntent,
    intentHash: intentHash(nfcIntent),
    decision: "deny",
    reasons: ["CAP_PER_TX_EXCEEDED"],
    stepUp: null,
    gateState: gateState("2026-12-21T20:00:00.100Z"),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: "150.00",
    currency: "USD",
    payee: nfcPayee,
    createdAt: "2026-12-21T20:00:00.200Z",
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-ossf66-agent",
  };
  finishRecord(nfcRecord, server);
  const nfcBody = {
    format: "nachweis/v1",
    note: "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-66-signed-refusal-replay/server and /agent. Signed deny: 150.00 USD exceeds capPerTx 120.00 USD (CAP_PER_TX_EXCEEDED). Payee display name is NFC Cafe with U+00E9. RFC 8785 hashes the name as stored and does not apply NFC or NFD (docs/nachweis-format.md §1, §3.4, §3.6).",
    exportedAt: "2026-12-21T20:00:01.000Z",
    subject: nfcRecord.id,
    records: [nfcRecord],
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee: nfcPayee, purposes: ["goods"], validFrom: "2026-12-21T19:00:00.000Z", validUntil: "2026-12-21T21:00:00.000Z",
    }),
    server: server.did,
  };
  const nfcOriginal = signExport(nfcBody, server);
  const nfcOriginalPath = join(dir, "refusal-original-nfc-payee.json");
  writeJson(nfcOriginalPath, nfcOriginal);

  // NFD replay of the NFC refusal: payee display name rewritten to Cafe plus
  // combining acute (U+0065 U+0301). Amount, currency and payee domain stay.
  const nfdPayee = { type: "domain", value: "shop.example", name: "Cafe\u0301" };
  const mutatedPayeeNfd = JSON.parse(JSON.stringify(nfcOriginal));
  mutatedPayeeNfd.records[0].intent.payee = nfdPayee;
  mutatedPayeeNfd.records[0].payee = nfdPayee;
  mutatedPayeeNfd.records[0].hash = recordHash(mutatedPayeeNfd.records[0]);
  const mutatedPayeeNfdPath = join(dir, "refusal-mutated-payee-nfd.json");
  writeJson(mutatedPayeeNfdPath, mutatedPayeeNfd);

  // Raw-token duplicate key: intent.amount appears twice, "150.00" then
  // "151.00". JSON.parse and json.load keep the last value. Hash is recomputed
  // over that last-wins object so the row is not rejected only as a stale hash.
  const lastWinsDup = JSON.parse(JSON.stringify(original));
  lastWinsDup.records[0].intent.amount = "151.00";
  lastWinsDup.records[0].hash = recordHash(lastWinsDup.records[0]);
  const duplicateAmountPath = join(dir, "refusal-duplicate-amount-key.json");
  const lastWinsText = JSON.stringify(lastWinsDup, null, 2) + "\n";
  const lastWinsNeedle = '"amount": "151.00"';
  if (!lastWinsText.includes(lastWinsNeedle)) {
    throw new Error("duplicate-key fixture: last-wins amount token missing");
  }
  writeFileSync(
    duplicateAmountPath,
    lastWinsText.replace(lastWinsNeedle, '"amount": "150.00",\n        "amount": "151.00"'),
  );

  writeVerify(originalPath, join(dir, "verify-original.json"), server.did);
  writeVerify(mutatedPath, join(dir, "verify-mutated-amount.json"), server.did);
  writeVerify(mutatedPayeePath, join(dir, "verify-mutated-payee.json"), server.did);
  writeVerify(mutatedAmountFormatPath, join(dir, "verify-mutated-amount-format.json"), server.did);
  writeVerify(nfcOriginalPath, join(dir, "verify-original-nfc-payee.json"), server.did);
  writeVerify(mutatedPayeeNfdPath, join(dir, "verify-mutated-payee-nfd.json"), server.did);
  writeVerify(duplicateAmountPath, join(dir, "verify-duplicate-amount-key.json"), server.did);
  console.log("wrote OpenSSF #66 vectors", server.did);
}

// --- 3. OpenSSF #61 revocation timestamp tie -----------------------------------

function revocationPair(opts: { omitSeq: boolean }) {
  const server = testKey("ossf-61-revocation-tie/server");
  const agent = testKey("ossf-61-revocation-tie/agent");
  const mandateId = "01INTEROPOSSF61TIE0000001";
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example" };
  const unsigned = {
    mandateId,
    agentId: agent.did,
    amount: "9.00",
    currency: "USD",
    payee,
    purpose: "goods",
    reference: {},
    rail: "mollie",
    protocol: "ap2",
    nonce: "ossf61-tie-allow-nonce-01",
    createdAt: "2026-12-20T10:15:00.000Z",
  };
  const intent = signedIntent(unsigned, agent);
  const common = {
    mandateId,
    agentId: agent.did,
    principalId: principal,
    rail: "mollie",
    amount: "9.00",
    currency: "USD",
    payee,
    stepUp: null,
    v: 2,
    agentName: "interop-ossf61-agent",
  };

  const records: any[] = [];
  const allow: any = {
    ...common,
    id: "M1-ALLOW",
    kind: "pay",
    refId: null,
    decision: "allow",
    reasons: ["OK"],
    gateState: gateState("2026-12-20T10:15:00.000Z"),
    intent,
    intentHash: intentHash(intent),
    railRef: null,
    railStatus: null,
    prevHash: GENESIS,
    createdAt: "2026-12-20T10:15:00.500Z",
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
  };
  finishRecord(allow, server);
  records.push(allow);

  // Same recorded instant on receivedAt and readAt, both inside 10:15Z.
  // nachweis/v1 §2.4 requires seconds, so the minute-precision tie is the
  // same-instant pair the format can express.
  const tie = "2026-12-20T10:15:30.000Z";
  const revocation: any = {
    id: "M1-REVOKE",
    kind: "revocation",
    refId: null,
    mandateId,
    agentId: null,
    principalId: principal,
    intent: null,
    intentHash: null,
    decision: null,
    reasons: [],
    stepUp: null,
    gateState: null,
    rail: null,
    railRef: null,
    railStatus: null,
    amount: null,
    currency: null,
    payee: null,
    createdAt: "2026-12-20T10:15:30.500Z",
    v: 2,
    mandateSeq: 2,
    mandatePrevHash: allow.hash,
    agentName: null,
    prevHash: allow.hash,
    requestedBy: principal,
    receivedAt: tie,
    receivedAtClock: "operator",
  };
  if (!opts.omitSeq) revocation.revocationSeq = 1;
  finishRecord(revocation, server);
  records.push(revocation);

  const execution: any = {
    ...common,
    id: "M1-EXEC",
    kind: "execution",
    refId: "M1-ALLOW",
    decision: null,
    reasons: [],
    gateState: null,
    intent,
    intentHash: intentHash(intent),
    railRef: "tr_interop_tie_1",
    railStatus: "open",
    prevHash: revocation.hash,
    createdAt: "2026-12-20T10:15:31.000Z",
    mandateSeq: 3,
    mandatePrevHash: revocation.hash,
    statusAtSubmission: { readAt: tie, revocationSeq: 0 },
  };
  finishRecord(execution, server);
  records.push(execution);

  const note = opts.omitSeq
    ? "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-61-revocation-tie/server and /agent. Pair B: receivedAt and statusAtSubmission.readAt are the same instant (2026-12-20T10:15:30.000Z). The revocation keeps receivedAt and omits revocationSeq. Hashes and signatures verify. revocationRead=NOT_COMPARED (revocation M1-REVOKE omits revocationSeq). Ordering is outside integrity verification. nachweis/v1 has no NOT_EVALUABLE token; NOT_COMPARED is the §3.8 result. The verifiers do not re-run the gate or decide whether authority was in force."
    : "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: ossf-61-revocation-tie/server and /agent. Pair A: receivedAt equals statusAtSubmission.readAt (2026-12-20T10:15:30.000Z) and revocationSeq 1 is above the read's 0, so revocationSeq decides: revocationRead=LAG. Hashes and signatures verify. LAG does not fail the export (docs/nachweis-format.md §3.8).";

  const body = {
    format: "nachweis/v1",
    note,
    exportedAt: "2026-12-20T10:15:32.000Z",
    subject: "M1-EXEC",
    records,
    credential: credential({
      mandateId, agentDid: agent.did, principal, currency: "USD", capPerTx: "120.00", fourEyesAbove: "120.00",
      payee, purposes: ["goods"], validFrom: "2026-12-20T10:00:00.000Z", validUntil: "2026-12-20T11:00:00.000Z",
    }),
    server: server.did,
  };
  return { doc: signExport(body, server), serverDid: server.did };
}

function writeOssf61() {
  const dir = join(INTEROP, "ossf-61-revocation-tie");
  const a = revocationPair({ omitSeq: false });
  const b = revocationPair({ omitSeq: true });
  const pathA = join(dir, "bundle-revocation-tie-a.json");
  const pathB = join(dir, "bundle-revocation-tie-b.json");
  writeJson(pathA, a.doc);
  writeJson(pathB, b.doc);
  writeVerify(pathA, join(dir, "verify-revocation-tie-a.json"), a.serverDid);
  writeVerify(pathB, join(dir, "verify-revocation-tie-b.json"), b.serverDid);
  console.log("wrote OpenSSF #61 vectors", a.serverDid);
}

const sha256Prefixed = (data: string) => "sha256:" + createHash("sha256").update(data).digest("hex");
const sha256Hex = (data: string) => createHash("sha256").update(data).digest("hex");

function stateDigest(state: unknown) {
  const canonical = canonicalize(state);
  return { canonical, hash: sha256Prefixed(canonical) };
}

// --- 4. ACP PR #343 approved-state binding ------------------------------------

function writeAcp343() {
  const dir = join(INTEROP, "acp-343-approved-state-binding");
  const buyer = testKey("acp-343-approved-state-binding/buyer");
  const seller = testKey("acp-343-approved-state-binding/seller");
  const approved_state = {
    total: 9500,
    currency: "usd",
    line_items: [
      { id: "li_notebook", quantity: 1, total: 8000 },
      { id: "li_shipping", quantity: 1, total: 1500 },
    ],
    merchant: "merchant.example",
    allowance: {
      max_amount: 9500,
      currency: "usd",
      merchant_id: "merchant.example",
      checkout_session_id: "cs_acp343_0001",
      expires_at: "2026-12-22T10:00:00.000Z",
    },
  };
  const approved = stateDigest(approved_state);
  const buyer_signature = signJcs(approved_state, buyer.privateKey);
  const noteBase = "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: acp-343-approved-state-binding/buyer and /seller. Approved state is RFC 8785 canonical JSON of { total, currency, line_items, merchant, allowance }. Amounts are integer minor units.";

  const canonicalDoc = {
    format: "acp-approved-state-binding/v1",
    note: noteBase + " Canonical-state vector: recompute JCS and SHA-256; no signature on this file.",
    vector: "canonical-state",
    approved_state,
    canonical: approved.canonical,
    approved_state_hash: approved.hash,
  };
  const canonicalPath = join(dir, "canonical-approved-state.json");
  writeJson(canonicalPath, canonicalDoc);
  writeVerify(canonicalPath, join(dir, "verify-canonical-approved-state.json"), seller.did);

  const matchComplete: any = {
    charged: true,
    recalculated: false,
    approved_state_hash: approved.hash,
    live_session_hash: approved.hash,
    timestamp: "2026-12-22T09:00:02.000Z",
  };
  matchComplete.signature = signJcs(matchComplete, seller.privateKey);
  const matchDoc = {
    format: "acp-approved-state-binding/v1",
    note: noteBase + " Match vector: live session equals the buyer-approved state. /complete charges. Buyer signed the approved state; seller signed the complete receipt.",
    vector: "match",
    buyer: buyer.did,
    seller: seller.did,
    server: seller.did,
    approved_state,
    canonical: approved.canonical,
    approved_state_hash: approved.hash,
    buyer_signature,
    live_session: approved_state,
    live_session_canonical: approved.canonical,
    live_session_hash: approved.hash,
    complete: matchComplete,
  };
  const matchPath = join(dir, "vector-match.json");
  writeJson(matchPath, matchDoc);
  writeVerify(matchPath, join(dir, "verify-match.json"), seller.did);

  const live_session = {
    total: 10500,
    currency: "usd",
    line_items: [
      { id: "li_notebook", quantity: 1, total: 8000 },
      { id: "li_shipping", quantity: 1, total: 1500 },
      { id: "li_service_fee", quantity: 1, total: 1000 },
    ],
    merchant: "merchant.example",
    allowance: approved_state.allowance,
  };
  const live = stateDigest(live_session);
  const refusal: any = {
    approved_state_hash: approved.hash,
    live_session_hash: live.hash,
    charged: false,
    recalculated: false,
    reason: "approved_state_mismatch",
    timestamp: "2026-12-22T09:00:03.000Z",
  };
  refusal.signature = signJcs(refusal, seller.privateKey);
  const refusalDoc = {
    format: "acp-approved-state-binding/v1",
    note: noteBase + " Tampered-session vector: a service-fee line appeared after approval. /complete refuses, does not recalculate or charge, and emits a seller-signed refusal carrying both approved_state_hash and live_session_hash.",
    vector: "refusal",
    buyer: buyer.did,
    seller: seller.did,
    server: seller.did,
    approved_state,
    canonical: approved.canonical,
    approved_state_hash: approved.hash,
    buyer_signature,
    live_session,
    live_session_canonical: live.canonical,
    live_session_hash: live.hash,
    complete: { charged: false, recalculated: false },
    refusal,
  };
  const refusalPath = join(dir, "vector-tampered-session.json");
  writeJson(refusalPath, refusalDoc);
  writeVerify(refusalPath, join(dir, "verify-tampered-session.json"), seller.did);

  const claimed = JSON.parse(JSON.stringify(matchDoc));
  claimed.note = noteBase + " Negative vector: live session drifted after approval, but /complete still claims a match and a charge. Stored live-session digest is recomputed over the drifted session; the original complete signature is left in place.";
  claimed.vector = "claimed-match";
  claimed.live_session = live_session;
  claimed.live_session_canonical = live.canonical;
  claimed.live_session_hash = live.hash;
  claimed.complete.live_session_hash = live.hash;
  const claimedPath = join(dir, "vector-tampered-claimed-match.json");
  writeJson(claimedPath, claimed);
  writeVerify(claimedPath, join(dir, "verify-tampered-claimed-match.json"), seller.did);
  console.log("wrote ACP #343 vectors", seller.did, buyer.did);
}

// --- 5. x402 #4116 signed delivery receipt ------------------------------------

const RECEIPT_SIGN_FIELDS = [
  "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp", "reason", "prev_hash",
] as const;

function receiptSignBody(r: Record<string, unknown>) {
  const body: Record<string, unknown> = {};
  for (const k of RECEIPT_SIGN_FIELDS) body[k] = r[k] ?? null;
  return body;
}

function finishReceipt(r: any, seller: { privateKey: KeyObject }, buyer?: { privateKey: KeyObject }) {
  const signBody = receiptSignBody(r);
  r.seller_signature = signJcs(signBody, seller.privateKey);
  if (buyer) r.buyer_signature = signJcs(signBody, buyer.privateKey);
  else r.buyer_signature = null;
  r.hash = sha256Hex(canonicalize({ ...signBody, seller_signature: r.seller_signature, buyer_signature: r.buyer_signature }));
  return r;
}

function writeX4024116() {
  const dir = join(INTEROP, "x402-4116-signed-delivery-receipt");
  const seller = testKey("x402-4116-signed-delivery-receipt/seller");
  const buyer = testKey("x402-4116-signed-delivery-receipt/buyer");
  const payment_payload = {
    x402Version: 1,
    scheme: "exact",
    network: "eip155:8453",
    payload: { nonce: "x402-4116-pay-0001", amount: "10000", asset: "USDC" },
  };
  const response_body = "{\"sku\":\"dataset-eth-usdt\",\"rows\":2}";
  const resource_url = "https://api.example.com/paid/data";
  const payment_payload_hash = sha256Prefixed(canonicalize(payment_payload));
  const response_body_hash = sha256Prefixed(response_body);

  const delivery: any = {
    kind: "delivery",
    payment_payload,
    payment_payload_hash,
    response_body,
    response_body_hash,
    resource_url,
    timestamp: "2026-12-22T09:10:01.000Z",
    reason: null,
    prev_hash: GENESIS,
  };
  finishReceipt(delivery, seller, buyer);

  const refusal: any = {
    kind: "refusal",
    payment_payload,
    payment_payload_hash,
    response_body: null,
    response_body_hash: null,
    resource_url,
    timestamp: "2026-12-22T09:10:21.000Z",
    reason: "timeout",
    prev_hash: delivery.hash,
  };
  finishReceipt(refusal, seller);

  const note = "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: x402-4116-signed-delivery-receipt/seller and /buyer. Seller-signed delivery receipt binds payment_payload_hash, response_body_hash, resource_url and timestamp before /settle. Buyer countersignature is present on the delivery. The refusal (timeout) is chained on the same append-only log.";
  const valid = {
    format: "x402-signed-delivery-receipt/v1",
    note,
    seller: seller.did,
    buyer: buyer.did,
    server: seller.did,
    receipts: [delivery, refusal],
  };
  const validPath = join(dir, "log-valid.json");
  writeJson(validPath, valid);
  writeVerify(validPath, join(dir, "verify-valid.json"), seller.did);

  const tamperedChain = JSON.parse(JSON.stringify(valid));
  tamperedChain.note = note + " Negative: refusal prev_hash no longer names the delivery receipt hash.";
  tamperedChain.receipts[1].prev_hash = "11".repeat(32);
  const chainPath = join(dir, "log-tampered-chain.json");
  writeJson(chainPath, tamperedChain);
  writeVerify(chainPath, join(dir, "verify-tampered-chain.json"), seller.did);

  const tamperedBody = JSON.parse(JSON.stringify(valid));
  tamperedBody.note = note + " Negative: delivery response_body edited after signing; stored hash and signatures left in place.";
  tamperedBody.receipts[0].response_body = "{\"sku\":\"dataset-sol-usdt\",\"rows\":2}";
  const bodyPath = join(dir, "log-tampered-body.json");
  writeJson(bodyPath, tamperedBody);
  writeVerify(bodyPath, join(dir, "verify-tampered-body.json"), seller.did);

  const schema = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: "https://prokura.network/schemas/x402-signed-delivery-receipt-v1.json",
    title: "x402 signed delivery and refusal receipt log (interop fixture)",
    type: "object",
    required: ["format", "seller", "buyer", "receipts"],
    properties: {
      format: { const: "x402-signed-delivery-receipt/v1" },
      seller: { type: "string" },
      buyer: { type: "string" },
      receipts: {
        type: "array",
        minItems: 1,
        items: {
          type: "object",
          required: [
            "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp",
            "reason", "prev_hash", "hash", "seller_signature",
          ],
          properties: {
            kind: { enum: ["delivery", "refusal"] },
            payment_payload_hash: { type: "string" },
            response_body_hash: { type: ["string", "null"] },
            resource_url: { type: "string" },
            timestamp: { type: "string" },
            reason: { enum: [null, "timeout", "payload_mismatch", "policy_block"] },
            prev_hash: { type: "string" },
            hash: { type: "string" },
            seller_signature: { type: "string" },
            buyer_signature: { type: ["string", "null"] },
          },
        },
      },
    },
  };
  writeJson(join(dir, "schema.json"), schema);
  console.log("wrote x402 #4116 vectors", seller.did, buyer.did);
}

// --- 6. ACP #340 evidence_links -----------------------------------------------

function writeExact(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

function prettyOctets(value: unknown): string {
  return JSON.stringify(value, null, 2) + "\n";
}

function compactOctets(pretty: string): string {
  return JSON.stringify(JSON.parse(pretty));
}

function acp340Receipt(opts: {
  server: { privateKey: KeyObject; did: string };
  agent: { privateKey: KeyObject; did: string };
  mandateId: string;
  recordId: string;
  amount: string;
  capPerTx: string;
  decision: "allow" | "deny";
  reasons: string[];
  nonce: string;
  createdAt: string;
  exportedAt: string;
  note: string;
}) {
  const principal = "did:web:interop.example";
  const payee = { type: "domain", value: "shop.example", name: "Example Shop" };
  const unsigned = {
    mandateId: opts.mandateId,
    agentId: opts.agent.did,
    amount: opts.amount,
    currency: "USD",
    payee,
    purpose: "goods",
    reference: { description: "ACP evidence_links interop receipt", item: "Field notebook" },
    rail: "mollie",
    protocol: "acp",
    nonce: opts.nonce,
    createdAt: opts.createdAt,
  };
  const intent = signedIntent(unsigned, opts.agent);
  const record: any = {
    id: opts.recordId,
    prevHash: GENESIS,
    kind: "pay",
    refId: null,
    mandateId: opts.mandateId,
    agentId: opts.agent.did,
    principalId: principal,
    intent,
    intentHash: intentHash(intent),
    decision: opts.decision,
    reasons: opts.reasons,
    stepUp: null,
    gateState: gateState(opts.createdAt.replace(".000Z", ".100Z")),
    rail: "mollie",
    railRef: null,
    railStatus: null,
    amount: opts.amount,
    currency: "USD",
    payee,
    createdAt: opts.createdAt.replace(".000Z", ".200Z"),
    v: 2,
    mandateSeq: 1,
    mandatePrevHash: GENESIS,
    agentName: "interop-acp340-agent",
  };
  finishRecord(record, opts.server);
  const body = {
    format: "nachweis/v1",
    note: opts.note,
    exportedAt: opts.exportedAt,
    subject: record.id,
    records: [record],
    credential: credential({
      mandateId: opts.mandateId,
      agentDid: opts.agent.did,
      principal,
      currency: "USD",
      capPerTx: opts.capPerTx,
      fourEyesAbove: opts.capPerTx,
      payee,
      purposes: ["goods"],
      validFrom: "2026-12-26T10:00:00.000Z",
      validUntil: "2026-12-26T12:00:00.000Z",
    }),
    server: opts.server.did,
  };
  return signExport(body, opts.server);
}

function writeAcp340() {
  const dir = join(INTEROP, "acp-340-evidence-links");
  const server = testKey("acp-340-evidence-links/server");
  const agent = testKey("acp-340-evidence-links/agent");
  const noteBase = "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: acp-340-evidence-links/server and /agent.";

  const allow = acp340Receipt({
    server, agent,
    mandateId: "01INTEROPACP340ALLOW00001",
    recordId: "01INTEROPACP340ALLOWREC01",
    amount: "24.00",
    capPerTx: "50.00",
    decision: "allow",
    reasons: ["OK"],
    nonce: "acp340-allow-nonce-0001",
    createdAt: "2026-12-26T11:00:00.000Z",
    exportedAt: "2026-12-26T11:00:01.000Z",
    note: noteBase + " Gate decision allow for a 24.00 USD field notebook under a 50.00 USD cap. evidence.record_digest hashes the exact carried octets of this file, which is distinct from the nachweis/v1 record hash.",
  });
  const deny = acp340Receipt({
    server, agent,
    mandateId: "01INTEROPACP340DENY000001",
    recordId: "01INTEROPACP340DENYREC001",
    amount: "80.00",
    capPerTx: "50.00",
    decision: "deny",
    reasons: ["CAP_PER_TX_EXCEEDED"],
    nonce: "acp340-deny-nonce-000001",
    createdAt: "2026-12-26T11:05:00.000Z",
    exportedAt: "2026-12-26T11:05:01.000Z",
    note: noteBase + " Signed deny: 80.00 USD exceeds capPerTx 50.00 USD (CAP_PER_TX_EXCEEDED). No order is created. A refused complete checkout session carries evidence.deal_id and evidence.record_digest for this receipt.",
  });
  const over = acp340Receipt({
    server, agent,
    mandateId: "01INTEROPACP340OVER000001",
    recordId: "01INTEROPACP340OVERREC001",
    amount: "36.00",
    capPerTx: "50.00",
    decision: "allow",
    reasons: ["OK"],
    nonce: "acp340-over-nonce-000001",
    createdAt: "2026-12-26T11:10:00.000Z",
    exportedAt: "2026-12-26T11:10:01.000Z",
    note: noteBase + " Gate decision allow for 36.00 USD under a 50.00 USD cap. The checkout session approved 24.00 USD. Digests can still match while the settled amount differs from the approved terms.",
  });

  const allowPretty = prettyOctets(allow);
  const allowCompact = compactOctets(allowPretty);
  const denyPretty = prettyOctets(deny);
  const overPretty = prettyOctets(over);
  const allowPath = join(dir, "receipt-allow.json");
  const compactPath = join(dir, "receipt-allow-compact.json");
  const denyPath = join(dir, "receipt-deny.json");
  const overPath = join(dir, "receipt-allow-over-amount.json");
  writeExact(allowPath, allowPretty);
  writeExact(compactPath, allowCompact);
  writeExact(denyPath, denyPretty);
  writeExact(overPath, overPretty);
  writeVerify(allowPath, join(dir, "verify-receipt-allow.json"), server.did);
  writeVerify(compactPath, join(dir, "verify-receipt-allow-compact.json"), server.did);
  writeVerify(denyPath, join(dir, "verify-receipt-deny.json"), server.did);
  writeVerify(overPath, join(dir, "verify-receipt-allow-over-amount.json"), server.did);

  const approved_terms = {
    amount: "24.00",
    currency: "USD",
    merchant: "shop.example",
    item: "Field notebook",
  };
  const termsPretty = prettyOctets(approved_terms);
  writeExact(join(dir, "terms-sealed.json"), termsPretty);
  const terms_digest = sha256Prefixed(termsPretty);
  const allow_digest = sha256Prefixed(allowPretty);
  const compact_digest = sha256Prefixed(allowCompact);
  const deny_digest = sha256Prefixed(denyPretty);
  const over_digest = sha256Prefixed(overPretty);
  if (allow_digest === compact_digest) throw new Error("pretty and compact allow receipts must hash differently");
  if (allow.records[0].hash !== JSON.parse(allowCompact).records[0].hash) {
    throw new Error("compact re-serialization must keep the nachweis/v1 record hash");
  }

  const allowDeal = "deal_acp340_allow_0001";
  const denyDeal = "deal_acp340_deny_0001";
  const overDeal = "deal_acp340_over_0001";

  const allowSettled = {
    format: "acp-evidence-links/v1",
    note: noteBase + " Allow/settled vector: checkout session and order event carry evidence.deal_id and evidence.record_digest over the exact carried octets of receipt-allow.json. terms_digest hashes terms-sealed.json. The nachweis/v1 record hash is a different value.",
    vector: "allow-settled",
    server: server.did,
    checkout_session: {
      id: "cs_acp340_allow_0001",
      status: "completed",
      currency: "usd",
      complete: { charged: true, refused: false },
      evidence: { deal_id: allowDeal, terms_digest, record_digest: allow_digest },
    },
    order_event: {
      type: "order.created",
      id: "ord_acp340_allow_0001",
      evidence: { deal_id: allowDeal, record_digest: allow_digest },
    },
    approved_terms,
    terms_octets: termsPretty,
    record_file: "receipt-allow.json",
    record_octets: allowPretty,
  };
  const allowSettledPath = join(dir, "vector-allow-settled.json");
  writeJson(allowSettledPath, allowSettled);
  writeVerify(allowSettledPath, join(dir, "verify-allow-settled.json"), server.did);

  const reserialized = {
    format: "acp-evidence-links/v1",
    note: noteBase + " Re-serialization vector: receipt-allow-compact.json is the same signed nachweis/v1 ALLOW receipt with compact JSON. The internal record hash and Ed25519 signatures stay valid. evidence.record_digest still cites the pretty-printed carried octets, so the link fails against the compact octets.",
    vector: "reserialized-mismatch",
    server: server.did,
    checkout_session: {
      id: "cs_acp340_allow_0001",
      status: "completed",
      currency: "usd",
      complete: { charged: true, refused: false },
      evidence: { deal_id: allowDeal, terms_digest, record_digest: allow_digest },
    },
    order_event: {
      type: "order.created",
      id: "ord_acp340_allow_0001",
      evidence: { deal_id: allowDeal, record_digest: allow_digest },
    },
    approved_terms,
    terms_octets: termsPretty,
    record_file: "receipt-allow-compact.json",
    record_octets: allowCompact,
    cited_record_file: "receipt-allow.json",
    cited_record_digest: allow_digest,
    carried_record_digest: compact_digest,
  };
  const reserializedPath = join(dir, "vector-reserialized-mismatch.json");
  writeJson(reserializedPath, reserialized);
  writeVerify(reserializedPath, join(dir, "verify-reserialized-mismatch.json"), server.did);

  const refused = {
    format: "acp-evidence-links/v1",
    note: noteBase + " Refused complete vector: no order is created. The checkout session carries evidence.deal_id and evidence.record_digest over the exact carried octets of receipt-deny.json, a signed nachweis/v1 pre-payment DENY.",
    vector: "refused-complete",
    server: server.did,
    checkout_session: {
      id: "cs_acp340_deny_0001",
      status: "canceled",
      currency: "usd",
      complete: { charged: false, refused: true },
      evidence: { deal_id: denyDeal, terms_digest, record_digest: deny_digest },
    },
    order_event: null,
    approved_terms,
    terms_octets: termsPretty,
    record_file: "receipt-deny.json",
    record_octets: denyPretty,
  };
  const refusedPath = join(dir, "vector-refused-complete.json");
  writeJson(refusedPath, refused);
  writeVerify(refusedPath, join(dir, "verify-refused-complete.json"), server.did);

  const tamperedDigest = {
    format: "acp-evidence-links/v1",
    note: noteBase + " Negative vector: receipt-allow.json is carried unchanged, but evidence.record_digest is rewritten. nachweis/v1 verification of the receipt still passes. The evidence link fails.",
    vector: "tampered-record-digest",
    server: server.did,
    checkout_session: {
      id: "cs_acp340_allow_0001",
      status: "completed",
      currency: "usd",
      complete: { charged: true, refused: false },
      evidence: { deal_id: allowDeal, terms_digest, record_digest: compact_digest },
    },
    order_event: {
      type: "order.created",
      id: "ord_acp340_allow_0001",
      evidence: { deal_id: allowDeal, record_digest: compact_digest },
    },
    approved_terms,
    terms_octets: termsPretty,
    record_file: "receipt-allow.json",
    record_octets: allowPretty,
  };
  const tamperedDigestPath = join(dir, "vector-tampered-record-digest.json");
  writeJson(tamperedDigestPath, tamperedDigest);
  writeVerify(tamperedDigestPath, join(dir, "verify-tampered-record-digest.json"), server.did);

  const amountMismatch = {
    format: "acp-evidence-links/v1",
    note: noteBase + " Negative vector: record_digest and terms_digest both match the carried octets, and the 36.00 USD ALLOW receipt verifies. The approved terms are 24.00 USD, so the settled line does not match.",
    vector: "settled-amount-mismatch",
    server: server.did,
    checkout_session: {
      id: "cs_acp340_over_0001",
      status: "completed",
      currency: "usd",
      complete: { charged: true, refused: false },
      evidence: { deal_id: overDeal, terms_digest, record_digest: over_digest },
    },
    order_event: {
      type: "order.created",
      id: "ord_acp340_over_0001",
      evidence: { deal_id: overDeal, record_digest: over_digest },
    },
    approved_terms,
    terms_octets: termsPretty,
    record_file: "receipt-allow-over-amount.json",
    record_octets: overPretty,
  };
  const amountMismatchPath = join(dir, "vector-settled-amount-mismatch.json");
  writeJson(amountMismatchPath, amountMismatch);
  writeVerify(amountMismatchPath, join(dir, "verify-settled-amount-mismatch.json"), server.did);
  console.log("wrote ACP #340 vectors", server.did, agent.did);
}

// --- 7. coinbase/agentkit #1748 BaseGuard402 pre-flight binding ----------------

const AGENTKIT_FORMAT = "agentkit-1748-baseguard402-preflight-binding/v1";
const BASEGUARD_URL = "https://x402.baseguard402.xyz/api/v1/kyb-check";
const BASEGUARD_HOST = "x402.baseguard402.xyz";
const BASEGUARD_PAY_TO = "0x811B8434b8365b48373a4620C1b9C8436Ea9833b";
const BASEGUARD_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

/** RFC 8032 section 7.1 vector 1. Throwaway TEST KEY, not a production key. */
function rfc8032Vector1Key(): { privateKey: KeyObject; publicKeyHex: string; spkiDerBase64: string } {
  const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
  return { privateKey, publicKeyHex: raw.toString("hex"), spkiDerBase64: spki.toString("base64") };
}

function x402Offer() {
  return {
    x402Version: 2,
    accepts: [
      {
        network: "eip155:8453",
        asset: BASEGUARD_ASSET,
        payTo: BASEGUARD_PAY_TO,
        amount: "10000",
      },
    ],
  };
}

function requirementDigest(offer: ReturnType<typeof x402Offer>): string {
  return sha256Hex(canonicalize({ ...offer.accepts[0], x402Version: offer.x402Version }));
}

function x402Credential(opts: {
  mandateId: string;
  agentDid: string;
  principal: string;
  capPerTx: string;
  fourEyesAbove: string;
  validFrom: string;
  validUntil: string;
}) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://prokura.network/ns/v1"],
    id: `urn:ulid:${opts.mandateId}`,
    type: ["VerifiableCredential", "AgentAuthorityCredential"],
    issuer: opts.principal,
    validFrom: opts.validFrom,
    validUntil: opts.validUntil,
    credentialSubject: {
      id: opts.agentDid,
      principal: { id: opts.principal, legalName: "interop test principal" },
      grantedBy: { name: "interop test", method: "demo-unsigned" },
      scope: {
        currency: "USDC",
        capPerTx: opts.capPerTx,
        capPeriod: { amount: "1.00", period: "P1D" },
        fourEyesAbove: opts.fourEyesAbove,
        payees: [{ type: "domain", value: BASEGUARD_HOST, name: "BaseGuard402" }],
        rails: ["x402"],
        purposes: ["api_usage"],
      },
      delegation: { subDelegate: false, maxDepth: 0, parent: null },
      evidence: { retainDays: 3650, exportFormat: "nachweis/v1" },
    },
  };
}

function signBaseGuardReceipt(payload: Record<string, unknown>, key: ReturnType<typeof rfc8032Vector1Key>) {
  const canonical = canonicalize(payload);
  return {
    payload,
    canonical_scheme: "jcs-rfc8785",
    payload_digest: sha256Hex(canonical),
    signature_scheme: "ed25519-rfc8032",
    signer_public_key: key.publicKeyHex,
    public_key_spki_der_base64: key.spkiDerBase64,
    key_discovery_url: "https://x402.baseguard402.xyz/.well-known/x402-decision-key.json",
    signature: sign(null, Buffer.from(canonical), key.privateKey).toString("hex"),
  };
}

function writeAgentkit1748() {
  const dir = join(INTEROP, "agentkit-1748-baseguard402-preflight-binding");
  const server = testKey("agentkit-1748-baseguard402-preflight-binding/server");
  const agent = testKey("agentkit-1748-baseguard402-preflight-binding/agent");
  const baseguard = rfc8032Vector1Key();
  const principal = "did:web:interop.example";
  const offer = x402Offer();
  const selected_requirement_digest = requirementDigest(offer);
  const payee = { type: "domain", value: BASEGUARD_HOST, name: "BaseGuard402" };
  const noteBase = "SYNTHETIC interop test data signed with a throwaway key. Not issued by Prokura. TEST KEY labels: agentkit-1748-baseguard402-preflight-binding/server and /agent. BaseGuard402 signatures use the RFC 8032 section 7.1 vector 1 throwaway seed.";

  function signedNachweis(opts: {
    mandateId: string;
    recordId: string;
    nonce: string;
    decision: "allow" | "step_up";
    reasons: string[];
    fourEyesAbove: string;
    createdAt: string;
    exportedAt: string;
    note: string;
    description: string;
  }) {
    const unsigned = {
      mandateId: opts.mandateId,
      agentId: agent.did,
      amount: "0.01",
      currency: "USDC",
      payee,
      purpose: "api_usage",
      reference: {
        description: opts.description,
        resource: BASEGUARD_URL,
      },
      rail: "x402",
      protocol: "mcp",
      nonce: opts.nonce,
      createdAt: opts.createdAt,
    };
    const intent = signedIntent(unsigned, agent);
    const record: any = {
      id: opts.recordId,
      prevHash: GENESIS,
      kind: "pay",
      refId: null,
      mandateId: opts.mandateId,
      agentId: agent.did,
      principalId: principal,
      intent,
      intentHash: intentHash(intent),
      decision: opts.decision,
      reasons: opts.reasons,
      stepUp: null,
      gateState: {
        ...gateState(opts.createdAt.replace(".000Z", ".100Z")),
        stepUpApproved: false,
      },
      rail: "x402",
      railRef: null,
      railStatus: null,
      amount: "0.01",
      currency: "USDC",
      payee,
      createdAt: opts.createdAt.replace(".000Z", ".200Z"),
      v: 2,
      mandateSeq: 1,
      mandatePrevHash: GENESIS,
      agentName: "interop-agentkit1748-agent",
    };
    finishRecord(record, server);
    const credential = x402Credential({
      mandateId: opts.mandateId,
      agentDid: agent.did,
      principal,
      capPerTx: "0.02",
      fourEyesAbove: opts.fourEyesAbove,
      validFrom: "2026-12-23T09:00:00.000Z",
      validUntil: "2026-12-23T11:00:00.000Z",
    });
    const body = {
      format: "nachweis/v1",
      note: opts.note,
      exportedAt: opts.exportedAt,
      subject: record.id,
      records: [record],
      credential,
      server: server.did,
    };
    return { exportDoc: signExport(body, server), intentHash: record.intentHash as string, credential };
  }

  const allowMandate = "01INTEROPAK1748BGALLOW0001";
  const allow = signedNachweis({
    mandateId: allowMandate,
    recordId: "01INTEROPAK1748BGALLOWREC1",
    nonce: "ak1748-allow-nonce01",
    decision: "allow",
    reasons: ["OK"],
    fourEyesAbove: "0.01",
    createdAt: "2026-12-23T10:00:00.000Z",
    exportedAt: "2026-12-23T10:00:01.000Z",
    note: noteBase + " Gate decision allow for a 0.01 USDC x402 payment to x402.baseguard402.xyz under a 0.02 USDC cap.",
    description: "BaseGuard402 KYB check for the bound x402 offer",
  });
  const allowPolicyDigest = sha256Hex(canonicalize(allow.credential.credentialSubject.scope));
  const allowReceipt = signBaseGuardReceipt({
    version: "x402-decision-v1",
    issued_at: "2026-12-23T10:00:00+00:00",
    url: BASEGUARD_URL,
    decision: "allowed",
    effective_policy_action: "allow",
    reason_codes: [
      "CANONICAL_HTTP_402",
      "MANDATE_VALID_WINDOW_OK",
      "MANDATE_RAIL_X402_ALLOWED",
      "PAYTO_VERIFIED_DNS",
      "HOST_ALLOWLIST_MATCH",
      "WITHIN_PER_TX_CAP",
    ],
    requirement_digest: selected_requirement_digest,
    policy_digest: allowPolicyDigest,
    policy_id: allowMandate,
    mandate_id: allowMandate,
    intent_hash: allow.intentHash,
    checked_pay_to: BASEGUARD_PAY_TO,
    amount_usdc: "0.01",
    network: "eip155:8453",
  }, baseguard);

  const allowBundle = {
    format: AGENTKIT_FORMAT,
    note: noteBase + " Allow vector: domain mandate, DNS _x402-payto proof, matching mandate_id and intent_hash, composed_decision allow.",
    discussion: "https://github.com/coinbase/agentkit/issues/1748",
    vector: "allow",
    server: server.did,
    x402_offer: offer,
    selected_requirement_digest,
    payout_proof: {
      checked_field: "payTo",
      status: "verified",
      level: "dns",
      source: "dns",
      matched_address: BASEGUARD_PAY_TO,
      matched_host: BASEGUARD_HOST,
      dns_match_scope: "exact",
      dns_label_distance: 0,
      recommended_action: "allow",
    },
    baseguard402_decision_receipt: allowReceipt,
    prokura_nachweis_record: allow.exportDoc,
  };
  const allowPath = join(dir, "bundle-allow.json");
  writeJson(allowPath, allowBundle);
  writeVerify(allowPath, join(dir, "verify-allow.json"), server.did);

  const stepMandate = "01INTEROPAK1748BGSTEPUP001";
  const step = signedNachweis({
    mandateId: stepMandate,
    recordId: "01INTEROPAK1748BGSTEPUPRC1",
    nonce: "ak1748-stepup-nonce1",
    decision: "step_up",
    reasons: ["FOUR_EYES_REQUIRED"],
    fourEyesAbove: "0.00",
    createdAt: "2026-12-23T10:05:00.000Z",
    exportedAt: "2026-12-23T10:05:01.000Z",
    note: noteBase + " Gate decision step_up: 0.01 USDC is above fourEyesAbove 0.00 USDC and stepUpApproved is false (FOUR_EYES_REQUIRED).",
    description: "BaseGuard402 KYB check requiring four-eyes approval",
  });
  const stepPolicyDigest = sha256Hex(canonicalize(step.credential.credentialSubject.scope));
  const stepReceipt = signBaseGuardReceipt({
    version: "x402-decision-v1",
    issued_at: "2026-12-23T10:05:00+00:00",
    url: BASEGUARD_URL,
    decision: "escalate",
    effective_policy_action: "prompt_human",
    reason_codes: ["FOUR_EYES_STEP_UP_REQUIRED"],
    requirement_digest: selected_requirement_digest,
    policy_digest: stepPolicyDigest,
    policy_id: stepMandate,
    mandate_id: stepMandate,
    intent_hash: step.intentHash,
    checked_pay_to: BASEGUARD_PAY_TO,
    amount_usdc: "0.01",
    network: "eip155:8453",
  }, baseguard);
  const stepBundle = {
    format: AGENTKIT_FORMAT,
    note: noteBase + " Four-eyes vector: nachweis/v1 decision step_up with reason FOUR_EYES_REQUIRED. BaseGuard402 still records its own escalate token FOUR_EYES_STEP_UP_REQUIRED.",
    discussion: "https://github.com/coinbase/agentkit/issues/1748",
    vector: "step_up",
    server: server.did,
    x402_offer: offer,
    selected_requirement_digest,
    baseguard402_decision_receipt: stepReceipt,
    prokura_nachweis_record: step.exportDoc,
  };
  const stepPath = join(dir, "bundle-four-eyes-stepup.json");
  writeJson(stepPath, stepBundle);
  writeVerify(stepPath, join(dir, "verify-four-eyes-stepup.json"), server.did);

  const tampered = signedNachweis({
    mandateId: allowMandate,
    recordId: "01INTEROPAK1748BGTAMPERREC",
    nonce: "ak1748-tamper-nonce1",
    decision: "allow",
    reasons: ["OK"],
    fourEyesAbove: "0.01",
    createdAt: "2026-12-23T10:10:00.000Z",
    exportedAt: "2026-12-23T10:10:01.000Z",
    note: noteBase + " Negative vector: this signed nachweis/v1 allow binds a different intent than the BaseGuard402 receipt.",
    description: "Different KYB check intent used as a replay against the original receipt",
  });
  if (tampered.intentHash === allow.intentHash) {
    throw new Error("tampered nachweis intentHash must differ from the allow receipt");
  }
  const tamperedBundle = {
    format: AGENTKIT_FORMAT,
    note: noteBase + " Negative vector: the BaseGuard402 receipt is the allow receipt. The nested nachweis/v1 export is independently signed and verifies, but its intentHash does not match the receipt (INTENT_HASH_MISMATCH).",
    discussion: "https://github.com/coinbase/agentkit/issues/1748",
    vector: "tampered-intent",
    server: server.did,
    x402_offer: offer,
    selected_requirement_digest,
    payout_proof: allowBundle.payout_proof,
    baseguard402_decision_receipt: allowReceipt,
    prokura_nachweis_record: tampered.exportDoc,
  };
  const tamperedPath = join(dir, "bundle-tampered-intent.json");
  writeJson(tamperedPath, tamperedBundle);
  writeVerify(tamperedPath, join(dir, "verify-tampered-intent.json"), server.did);
  console.log("wrote agentkit #1748 BaseGuard402 vectors", server.did, agent.did);
}

writeAp2();
writeAp2ReviewBinding();
writeOssf66();
writeOssf61();
writeAcp343();
writeAcp340();
writeX4024116();
writeAgentkit1748();
