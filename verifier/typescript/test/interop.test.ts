import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAny, verifyNachweis } from "../src/index.js";

const interop = (dir: string, file: string) =>
  JSON.parse(readFileSync(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url), "utf8"));
const interopText = (dir: string, file: string) =>
  readFileSync(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url), "utf8");
const interopPath = (dir: string, file: string) =>
  fileURLToPath(new URL(`../../../fixtures/interop/${dir}/${file}`, import.meta.url));

function runCli(file: string, did: string, json = false) {
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const args = ["--import", "tsx", cli, file, "--server-key", did];
  if (json) args.push("--json");
  return spawnSync(process.execPath, args, { encoding: "utf8" });
}

function assertCliMatchesCommitted(dir: string, bundle: string, verifyFile: string, expectOk: boolean) {
  const doc = interop(dir, bundle);
  const committed = interopText(dir, verifyFile);
  const ts = runCli(interopPath(dir, bundle), doc.server, true);
  assert.equal(ts.status, expectOk ? 0 : 1, ts.stderr);
  assert.equal(ts.stdout, committed);
  const lib = verifyNachweis(doc, { serverKey: doc.server });
  assert.deepEqual(JSON.parse(JSON.stringify({ kind: "nachweis", ...lib })), JSON.parse(committed));
}

test("AP2/TruceHQ allow bundle verifies and pins intentHash", () => {
  const d = interop("ap2-trucehq-ambiguous-description", "bundle-allow.json");
  assert.equal(d.records[0].decision, "allow");
  assert.deepEqual(d.records[0].reasons, ["OK"]);
  assert.equal(d.records[0].intent.reference.description, "running shoes, size 42, not white, under $120");
  assert.equal(d.records[0].intent.reference.item, "cream running shoes, size 42");
  assert.equal(d.records[0].intent.amount, "95.00");
  assert.equal(d.records[0].amount, "95.00");
  assert.equal(d.records[0].currency, "USD");
  assert.equal(d.credential.credentialSubject.scope.capPerTx, "120.00");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assert.equal(r.records[0].agentSignature, "OK");
  assertCliMatchesCommitted("ap2-trucehq-ambiguous-description", "bundle-allow.json", "verify-allow.json", true);
  const text = runCli(interopPath("ap2-trucehq-ambiguous-description", "bundle-allow.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("AP2/TruceHQ tampered description fails integrity", () => {
  const original = interop("ap2-trucehq-ambiguous-description", "bundle-allow.json");
  const d = interop("ap2-trucehq-ambiguous-description", "bundle-tampered-description.json");
  assert.equal(d.records[0].intent.reference.description, "running shoes, size 42, white or cream, under $120");
  assert.equal(d.records[0].hash, original.records[0].hash);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.proof.signature, original.proof.signature);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
  assert.equal(r.records[0].hash, "FAIL");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ap2-trucehq-ambiguous-description",
    "bundle-tampered-description.json",
    "verify-tampered-description.json",
    false,
  );
});

test("AP2 #393 review_binding allow bundle verifies and stays silent on interpretation", () => {
  const d = interop("ap2-393-review-binding", "bundle-allow.json");
  const summary = readFileSync(new URL("../../../fixtures/interop/ap2-393-review-binding/rendered-summary.en-US.txt", import.meta.url));
  const german = readFileSync(new URL("../../../fixtures/interop/ap2-393-review-binding/rendered-summary.de-DE.txt", import.meta.url));
  const digest = "sha256:" + createHash("sha256").update(summary).digest("hex");
  const germanDigest = "sha256:" + createHash("sha256").update(german).digest("hex");
  assert.equal(d.records[0].decision, "allow");
  assert.deepEqual(d.records[0].reasons, ["OK"]);
  assert.equal(d.records[0].intent.amount, "24.00");
  assert.equal(d.records[0].amount, "24.00");
  assert.equal(d.records[0].currency, "EUR");
  assert.equal(d.records[0].intent.payee.value, "shop.example");
  assert.equal(d.records[0].payee.value, "shop.example");
  assert.equal(d.records[0].intent.reference.item, "Field notebook");
  assert.equal(d.records[0].intent.review_binding.rendered_summary_digest, digest);
  assert.notEqual(digest, germanDigest);
  assert.equal(d.records[0].intent.review_binding.language_tag, "en-US");
  assert.equal(d.records[0].intent.review_binding.terms_locale, "de-DE");
  assert.notEqual(
    d.records[0].intent.review_binding.language_tag,
    d.records[0].intent.review_binding.terms_locale,
  );
  assert.match(summary.toString("utf8"), /30 Tage Rückgaberecht/);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assert.equal(r.records[0].agentSignature, "OK");
  const report = JSON.stringify(r);
  assert.equal(report.includes("interpretation"), false);
  assert.equal(report.includes("disputed"), false);
  assertCliMatchesCommitted("ap2-393-review-binding", "bundle-allow.json", "verify-allow.json", true);
  const committed = interopText("ap2-393-review-binding", "verify-allow.json");
  assert.equal(committed.includes("interpretation"), false);
  assert.equal(committed.includes("disputed"), false);
  const text = runCli(interopPath("ap2-393-review-binding", "bundle-allow.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
  assert.equal(text.stdout.includes("interpretation"), false);
  assert.equal(text.stdout.includes("disputed"), false);
});

test("AP2 #393 tampered review_binding fails integrity", () => {
  const original = interop("ap2-393-review-binding", "bundle-allow.json");
  const d = interop("ap2-393-review-binding", "bundle-tampered-review-binding.json");
  assert.equal(d.records[0].intent.review_binding.terms_locale, "en-US");
  assert.equal(d.records[0].intent.review_binding.language_tag, original.records[0].intent.review_binding.language_tag);
  assert.equal(
    d.records[0].intent.review_binding.rendered_summary_digest,
    original.records[0].intent.review_binding.rendered_summary_digest,
  );
  assert.equal(d.records[0].hash, original.records[0].hash);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.proof.signature, original.proof.signature);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.verdict, "not_verified");
  assert.equal(r.records[0].hash, "FAIL");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ap2-393-review-binding",
    "bundle-tampered-review-binding.json",
    "verify-tampered-review-binding.json",
    false,
  );
});

test("OpenSSF #66 signed refusal verifies", () => {
  const d = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  assert.equal(d.records[0].decision, "deny");
  assert.deepEqual(d.records[0].reasons, ["CAP_PER_TX_EXCEEDED"]);
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].mandateSeq, 1);
  assert.equal(typeof d.records[0].intentHash, "string");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assertCliMatchesCommitted("ossf-66-signed-refusal-replay", "refusal-original.json", "verify-original.json", true);
});

test("OpenSSF #66 mutated-amount replay fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-amount.json");
  assert.equal(d.records[0].intent.amount, "15.00");
  assert.equal(d.records[0].amount, "15.00");
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-amount.json",
    "verify-mutated-amount.json",
    false,
  );
});

test("OpenSSF #66 same-amount different-payee replay fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-payee.json");
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].amount, "150.00");
  assert.equal(d.records[0].intent.currency, "USD");
  assert.equal(d.records[0].currency, "USD");
  assert.equal(d.records[0].intent.amount, original.records[0].intent.amount);
  assert.equal(d.records[0].amount, original.records[0].amount);
  assert.equal(d.records[0].intent.currency, original.records[0].intent.currency);
  assert.equal(d.records[0].currency, original.records[0].currency);
  assert.equal(d.records[0].intent.payee.value, "other-shop.example");
  assert.equal(d.records[0].payee.value, "other-shop.example");
  assert.notEqual(d.records[0].intent.payee.value, original.records[0].intent.payee.value);
  assert.notEqual(d.records[0].payee.value, original.records[0].payee.value);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-payee.json",
    "verify-mutated-payee.json",
    false,
  );
});

test("OpenSSF #66 amount format 150.0 vs 150.00 fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-amount-format.json");
  assert.equal(d.records[0].intent.amount, "150.0");
  assert.equal(d.records[0].amount, "150.0");
  assert.notEqual(d.records[0].intent.amount, original.records[0].intent.amount);
  assert.equal(d.records[0].intent.currency, original.records[0].intent.currency);
  assert.equal(d.records[0].intent.payee.value, original.records[0].intent.payee.value);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-amount-format.json",
    "verify-mutated-amount-format.json",
    false,
  );
});

test("OpenSSF #66 NFC payee refusal verifies", () => {
  const d = interop("ossf-66-signed-refusal-replay", "refusal-original-nfc-payee.json");
  assert.equal(d.records[0].decision, "deny");
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].intent.payee.value, "shop.example");
  assert.equal(d.records[0].intent.payee.name, "Caf\u00e9");
  assert.equal(d.records[0].payee.name, "Caf\u00e9");
  assert.equal(d.records[0].intent.payee.name, d.records[0].intent.payee.name.normalize("NFC"));
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-original-nfc-payee.json",
    "verify-original-nfc-payee.json",
    true,
  );
});

test("OpenSSF #66 NFD payee replay of the NFC refusal fails intentHash and record signature", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original-nfc-payee.json");
  const d = interop("ossf-66-signed-refusal-replay", "refusal-mutated-payee-nfd.json");
  assert.equal(d.records[0].intent.amount, "150.00");
  assert.equal(d.records[0].amount, "150.00");
  assert.equal(d.records[0].intent.payee.value, "shop.example");
  assert.equal(d.records[0].payee.value, "shop.example");
  assert.equal(d.records[0].intent.payee.name, "Cafe\u0301");
  assert.equal(d.records[0].payee.name, "Cafe\u0301");
  assert.notEqual(d.records[0].intent.payee.name, original.records[0].intent.payee.name);
  assert.equal(d.records[0].intent.payee.name.normalize("NFC"), original.records[0].intent.payee.name);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-mutated-payee-nfd.json",
    "verify-mutated-payee-nfd.json",
    false,
  );
});

test("OpenSSF #66 duplicate intent.amount keys fail after last-wins parse", () => {
  const original = interop("ossf-66-signed-refusal-replay", "refusal-original.json");
  const raw = interopText("ossf-66-signed-refusal-replay", "refusal-duplicate-amount-key.json");
  assert.match(raw, /"amount": "150.00",\n        "amount": "151.00"/);
  assert.equal((raw.match(/"amount": "150.00"/g) ?? []).length, 2);
  assert.equal((raw.match(/"amount": "151.00"/g) ?? []).length, 1);
  const d = JSON.parse(raw);
  assert.equal(d.records[0].intent.amount, "151.00");
  assert.equal(d.records[0].amount, original.records[0].amount);
  assert.equal(d.records[0].signature, original.records[0].signature);
  assert.equal(d.records[0].intent.agentSignature, original.records[0].intent.agentSignature);
  assert.equal(d.records[0].intentHash, original.records[0].intentHash);
  assert.equal(d.proof.signature, original.proof.signature);
  assert.notEqual(d.records[0].hash, original.records[0].hash);
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].intentHash, "FAIL");
  assert.equal(r.records[0].signature, "FAIL");
  assert.equal(r.records[0].agentSignature, "FAIL");
  assert.equal(r.exportProof, "FAIL");
  assertCliMatchesCommitted(
    "ossf-66-signed-refusal-replay",
    "refusal-duplicate-amount-key.json",
    "verify-duplicate-amount-key.json",
    false,
  );
});

test("OpenSSF #61 pair A: same-instant tie with revocationSeq is LAG, integrity holds", () => {
  const d = interop("ossf-61-revocation-tie", "bundle-revocation-tie-a.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
  assert.equal(d.records[1].receivedAt, d.records[2].statusAtSubmission.readAt);
  assert.equal(d.records[1].receivedAt, "2026-12-20T10:15:30.000Z");
  assert.equal(d.records[1].revocationSeq, 1);
  assert.equal(d.records[2].statusAtSubmission.revocationSeq, 0);
  assert.equal(r.records[1].revocation, "OK");
  assert.equal(
    r.records[2].revocationRead,
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-12-20T10:15:30.000Z equals readAt 2026-12-20T10:15:30.000Z and is above revocationSeq 0)",
  );
  assert.equal(r.revocationReadsLagging, 1);
  assertCliMatchesCommitted("ossf-61-revocation-tie", "bundle-revocation-tie-a.json", "verify-revocation-tie-a.json", true);
});

test("OpenSSF #61 pair B: same-instant tie without revocationSeq is NOT_COMPARED, integrity holds", () => {
  const d = interop("ossf-61-revocation-tie", "bundle-revocation-tie-b.json");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  for (const rec of r.records) {
    assert.equal(rec.hash, "OK");
    assert.equal(rec.signature, "OK");
  }
  assert.equal(d.records[1].receivedAt, d.records[2].statusAtSubmission.readAt);
  assert.equal(d.records[1].revocationSeq, undefined);
  assert.equal(r.records[1].revocation, "OK");
  assert.equal(r.records[2].revocationRead, "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)");
  assert.equal(r.revocationReadsLagging, 0);
  assertCliMatchesCommitted("ossf-61-revocation-tie", "bundle-revocation-tie-b.json", "verify-revocation-tie-b.json", true);
  const dir = mkdtempSync(join(tmpdir(), "interop-"));
  const path = join(dir, "tie-b.json");
  writeFileSync(path, JSON.stringify(d));
  const text = runCli(path, d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /revocationRead=NOT_COMPARED/);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

function assertInteropCli(dir: string, bundle: string, verifyFile: string, expectOk: boolean, serverKey: string) {
  const committed = interopText(dir, verifyFile);
  const ts = runCli(interopPath(dir, bundle), serverKey, true);
  assert.equal(ts.status, expectOk ? 0 : 1, ts.stderr);
  assert.equal(ts.stdout, committed);
  const lib = verifyAny(interop(dir, bundle), { serverKey });
  assert.deepEqual(JSON.parse(JSON.stringify(lib)), JSON.parse(committed));
}

test("ACP #343 canonical approved-state serialization verifies", () => {
  const d = interop("acp-343-approved-state-binding", "canonical-approved-state.json");
  const seller = interop("acp-343-approved-state-binding", "vector-match.json").server;
  assert.equal(d.vector, "canonical-state");
  assert.deepEqual(Object.keys(d.approved_state).sort(), ["allowance", "currency", "line_items", "merchant", "total"]);
  assert.equal(d.approved_state.total, 9500);
  assert.equal(d.approved_state.currency, "usd");
  const r = verifyAny(d, { serverKey: seller });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.canonical, "OK");
  assert.equal(r.approvedStateHash, "OK");
  assertInteropCli(
    "acp-343-approved-state-binding",
    "canonical-approved-state.json",
    "verify-canonical-approved-state.json",
    true,
    seller,
  );
});

test("ACP #343 approved-state match verifies with public keys only", () => {
  const d = interop("acp-343-approved-state-binding", "vector-match.json");
  assert.equal(d.vector, "match");
  assert.equal(d.approved_state_hash, d.live_session_hash);
  assert.equal(d.complete.charged, true);
  assert.equal(d.complete.recalculated, false);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.binding, "MATCH");
  assert.equal(r.buyerSignature, "OK");
  assert.equal(r.sellerSignature, "OK");
  assertInteropCli("acp-343-approved-state-binding", "vector-match.json", "verify-match.json", true, d.server);
  const text = runCli(interopPath("acp-343-approved-state-binding", "vector-match.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("ACP #343 tampered session emits a signed refusal with both hashes", () => {
  const match = interop("acp-343-approved-state-binding", "vector-match.json");
  const d = interop("acp-343-approved-state-binding", "vector-tampered-session.json");
  assert.equal(d.vector, "refusal");
  assert.notEqual(d.live_session_hash, d.approved_state_hash);
  assert.equal(d.complete.charged, false);
  assert.equal(d.complete.recalculated, false);
  assert.equal(d.refusal.approved_state_hash, d.approved_state_hash);
  assert.equal(d.refusal.live_session_hash, d.live_session_hash);
  assert.equal(d.buyer_signature, match.buyer_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.binding, "MISMATCH");
  assert.equal(r.charged, false);
  assert.equal(r.recalculated, false);
  assert.equal(r.sellerSignature, "OK");
  assertInteropCli("acp-343-approved-state-binding", "vector-tampered-session.json", "verify-tampered-session.json", true, d.server);
});

test("ACP #343 claimed match against a drifted session fails", () => {
  const d = interop("acp-343-approved-state-binding", "vector-tampered-claimed-match.json");
  assert.equal(d.vector, "claimed-match");
  assert.notEqual(d.approved_state_hash, d.live_session_hash);
  assert.equal(d.complete.charged, true);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.binding, "MISMATCH");
  assert.equal(r.outcome, "FAIL");
  assertInteropCli(
    "acp-343-approved-state-binding",
    "vector-tampered-claimed-match.json",
    "verify-tampered-claimed-match.json",
    false,
    d.server,
  );
});

test("x402 #4116 valid delivery and signed timeout refusal verify on the hash chain", () => {
  const d = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  assert.equal(d.receipts[0].kind, "delivery");
  assert.equal(d.receipts[1].kind, "refusal");
  assert.equal(d.receipts[1].reason, "timeout");
  assert.equal(d.receipts[1].prev_hash, d.receipts[0].hash);
  assert.equal(typeof d.receipts[0].buyer_signature, "string");
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.chain, "OK");
  assert.equal(r.receipts[0].sellerSignature, "OK");
  assert.equal(r.receipts[0].buyerSignature, "OK");
  assert.equal(r.receipts[1].sellerSignature, "OK");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-valid.json", "verify-valid.json", true, d.server);
  const text = runCli(interopPath("x402-4116-signed-delivery-receipt", "log-valid.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("x402 #4116 tampered chain is rejected", () => {
  const original = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  const d = interop("x402-4116-signed-delivery-receipt", "log-tampered-chain.json");
  assert.notEqual(d.receipts[1].prev_hash, original.receipts[1].prev_hash);
  assert.equal(d.receipts[1].seller_signature, original.receipts[1].seller_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.chain, "FAIL");
  assert.equal(r.receipts[1].prevHash, "FAIL");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-tampered-chain.json", "verify-tampered-chain.json", false, d.server);
});

test("x402 #4116 tampered response body is rejected", () => {
  const original = interop("x402-4116-signed-delivery-receipt", "log-valid.json");
  const d = interop("x402-4116-signed-delivery-receipt", "log-tampered-body.json");
  assert.notEqual(d.receipts[0].response_body, original.receipts[0].response_body);
  assert.equal(d.receipts[0].response_body_hash, original.receipts[0].response_body_hash);
  assert.equal(d.receipts[0].seller_signature, original.receipts[0].seller_signature);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.receipts[0].responseBodyHash, "FAIL");
  assertInteropCli("x402-4116-signed-delivery-receipt", "log-tampered-body.json", "verify-tampered-body.json", false, d.server);
});

const acp340Digest = (file: string) =>
  "sha256:" + createHash("sha256").update(readFileSync(new URL(`../../../fixtures/interop/acp-340-evidence-links/${file}`, import.meta.url))).digest("hex");

test("ACP #340 signed ALLOW receipt verifies and record_digest hashes carried octets", () => {
  const d = interop("acp-340-evidence-links", "receipt-allow.json");
  const octets = interopText("acp-340-evidence-links", "receipt-allow.json");
  const digest = acp340Digest("receipt-allow.json");
  assert.equal(d.records[0].decision, "allow");
  assert.deepEqual(d.records[0].reasons, ["OK"]);
  assert.equal(d.records[0].amount, "24.00");
  assert.equal(d.records[0].currency, "USD");
  assert.equal(d.records[0].intent.protocol, "acp");
  assert.notEqual(digest, "sha256:" + d.records[0].hash);
  assert.equal(digest, "sha256:" + createHash("sha256").update(octets).digest("hex"));
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assert.equal(r.records[0].intentHash, "OK");
  assert.equal(r.records[0].agentSignature, "OK");
  assertCliMatchesCommitted("acp-340-evidence-links", "receipt-allow.json", "verify-receipt-allow.json", true);
});

test("ACP #340 compact re-serialization keeps nachweis/v1 hash and signatures, changes record_digest", () => {
  const pretty = interop("acp-340-evidence-links", "receipt-allow.json");
  const compact = interop("acp-340-evidence-links", "receipt-allow-compact.json");
  const prettyOctets = interopText("acp-340-evidence-links", "receipt-allow.json");
  const compactOctets = interopText("acp-340-evidence-links", "receipt-allow-compact.json");
  assert.notEqual(prettyOctets, compactOctets);
  assert.equal(JSON.stringify(JSON.parse(prettyOctets)), compactOctets);
  assert.equal(compact.records[0].hash, pretty.records[0].hash);
  assert.equal(compact.records[0].signature, pretty.records[0].signature);
  assert.equal(compact.records[0].intent.agentSignature, pretty.records[0].intent.agentSignature);
  assert.equal(compact.proof.signature, pretty.proof.signature);
  assert.notEqual(acp340Digest("receipt-allow.json"), acp340Digest("receipt-allow-compact.json"));
  const r = verifyNachweis(compact, { serverKey: compact.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.records[0].hash, "OK");
  assert.equal(r.records[0].signature, "OK");
  assertCliMatchesCommitted("acp-340-evidence-links", "receipt-allow-compact.json", "verify-receipt-allow-compact.json", true);
});

test("ACP #340 signed DENY receipt verifies", () => {
  const d = interop("acp-340-evidence-links", "receipt-deny.json");
  assert.equal(d.records[0].decision, "deny");
  assert.deepEqual(d.records[0].reasons, ["CAP_PER_TX_EXCEEDED"]);
  assert.equal(d.records[0].amount, "80.00");
  const r = verifyNachweis(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.exportProof, "OK");
  assertCliMatchesCommitted("acp-340-evidence-links", "receipt-deny.json", "verify-receipt-deny.json", true);
});

test("ACP #340 allow/settled evidence link verifies", () => {
  const d = interop("acp-340-evidence-links", "vector-allow-settled.json");
  const receipt = interop("acp-340-evidence-links", "receipt-allow.json");
  assert.equal(d.vector, "allow-settled");
  assert.equal(d.checkout_session.evidence.deal_id, d.order_event.evidence.deal_id);
  assert.equal(d.checkout_session.evidence.record_digest, acp340Digest("receipt-allow.json"));
  assert.equal(d.order_event.evidence.record_digest, d.checkout_session.evidence.record_digest);
  assert.equal(d.checkout_session.evidence.terms_digest, acp340Digest("terms-sealed.json"));
  assert.equal(d.record_octets, interopText("acp-340-evidence-links", "receipt-allow.json"));
  assert.notEqual(d.checkout_session.evidence.record_digest, "sha256:" + receipt.records[0].hash);
  assert.equal(d.approved_terms.amount, "24.00");
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.recordDigest, "OK");
  assert.equal(r.termsDigest, "OK");
  assert.equal(r.nachweis, "OK");
  assert.equal(r.link, "MATCH");
  assert.equal(r.settledLine, "MATCH");
  assert.equal(r.order, "PRESENT");
  assert.equal(r.decision, "allow");
  assertInteropCli("acp-340-evidence-links", "vector-allow-settled.json", "verify-allow-settled.json", true, d.server);
  const text = runCli(interopPath("acp-340-evidence-links", "vector-allow-settled.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("ACP #340 re-serialized receipt fails the evidence link while nachweis/v1 still verifies", () => {
  const d = interop("acp-340-evidence-links", "vector-reserialized-mismatch.json");
  const pretty = interop("acp-340-evidence-links", "receipt-allow.json");
  const compact = JSON.parse(d.record_octets);
  assert.equal(d.vector, "reserialized-mismatch");
  assert.equal(d.record_octets, interopText("acp-340-evidence-links", "receipt-allow-compact.json"));
  assert.equal(d.checkout_session.evidence.record_digest, acp340Digest("receipt-allow.json"));
  assert.notEqual(d.checkout_session.evidence.record_digest, acp340Digest("receipt-allow-compact.json"));
  assert.equal(compact.records[0].hash, pretty.records[0].hash);
  assert.equal(compact.records[0].signature, pretty.records[0].signature);
  const nachweis = verifyNachweis(compact, { serverKey: d.server });
  assert.equal(nachweis.ok, true, JSON.stringify(nachweis, null, 2));
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.recordDigest, "FAIL");
  assert.equal(r.nachweis, "OK");
  assert.equal(r.link, "MISMATCH");
  assertInteropCli("acp-340-evidence-links", "vector-reserialized-mismatch.json", "verify-reserialized-mismatch.json", false, d.server);
});

test("ACP #340 refused complete keeps deal_id and record_digest on a signed DENY with no order", () => {
  const d = interop("acp-340-evidence-links", "vector-refused-complete.json");
  const receipt = interop("acp-340-evidence-links", "receipt-deny.json");
  assert.equal(d.vector, "refused-complete");
  assert.equal(d.order_event, null);
  assert.equal(d.checkout_session.complete.charged, false);
  assert.equal(d.checkout_session.complete.refused, true);
  assert.equal(typeof d.checkout_session.evidence.deal_id, "string");
  assert.equal(d.checkout_session.evidence.record_digest, acp340Digest("receipt-deny.json"));
  assert.equal(d.record_octets, interopText("acp-340-evidence-links", "receipt-deny.json"));
  assert.equal(receipt.records[0].decision, "deny");
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.recordDigest, "OK");
  assert.equal(r.nachweis, "OK");
  assert.equal(r.order, "ABSENT");
  assert.equal(r.decision, "deny");
  assert.equal(r.charged, false);
  assert.equal(r.settledLine, "NOT_CHECKED");
  assertInteropCli("acp-340-evidence-links", "vector-refused-complete.json", "verify-refused-complete.json", true, d.server);
});

test("ACP #340 tampered record_digest fails the evidence link", () => {
  const original = interop("acp-340-evidence-links", "vector-allow-settled.json");
  const d = interop("acp-340-evidence-links", "vector-tampered-record-digest.json");
  assert.equal(d.vector, "tampered-record-digest");
  assert.equal(d.record_octets, original.record_octets);
  assert.notEqual(d.checkout_session.evidence.record_digest, original.checkout_session.evidence.record_digest);
  assert.equal(d.checkout_session.evidence.record_digest, acp340Digest("receipt-allow-compact.json"));
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.recordDigest, "FAIL");
  assert.equal(r.nachweis, "OK");
  assert.equal(r.link, "MISMATCH");
  assertInteropCli("acp-340-evidence-links", "vector-tampered-record-digest.json", "verify-tampered-record-digest.json", false, d.server);
});

test("ACP #340 settled amount mismatch against approved terms is rejected", () => {
  const d = interop("acp-340-evidence-links", "vector-settled-amount-mismatch.json");
  const receipt = interop("acp-340-evidence-links", "receipt-allow-over-amount.json");
  assert.equal(d.vector, "settled-amount-mismatch");
  assert.equal(d.approved_terms.amount, "24.00");
  assert.equal(receipt.records[0].amount, "36.00");
  assert.equal(receipt.records[0].decision, "allow");
  assert.equal(d.checkout_session.evidence.record_digest, acp340Digest("receipt-allow-over-amount.json"));
  assert.equal(d.checkout_session.evidence.terms_digest, acp340Digest("terms-sealed.json"));
  const nachweis = verifyNachweis(receipt, { serverKey: receipt.server });
  assert.equal(nachweis.ok, true, JSON.stringify(nachweis, null, 2));
  assertCliMatchesCommitted("acp-340-evidence-links", "receipt-allow-over-amount.json", "verify-receipt-allow-over-amount.json", true);
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.recordDigest, "OK");
  assert.equal(r.termsDigest, "OK");
  assert.equal(r.nachweis, "OK");
  assert.equal(r.link, "MATCH");
  assert.equal(r.settledLine, "MISMATCH");
  assertInteropCli("acp-340-evidence-links", "vector-settled-amount-mismatch.json", "verify-settled-amount-mismatch.json", false, d.server);
});

const AGENTKIT_DIR = "agentkit-1748-baseguard402-preflight-binding";
const DEMO_MANDATE = "01M8C99TD64W7PVCKF0X97TESV";
const DEMO_INTENT = "sha256:74d1ba1ccf8d3faa260b402fda1faa83ecc86bc8225bfbc053487d6d1ebf400f";

test("agentkit #1748 allow bundle verifies signed nachweis/v1 and joins the x402 offer", () => {
  const d = interop(AGENTKIT_DIR, "bundle-allow.json");
  const nachweis = d.prokura_nachweis_record;
  assert.equal(d.format, "agentkit-1748-baseguard402-preflight-binding/v1");
  assert.equal(d.vector, "allow");
  assert.equal(nachweis.format, "nachweis/v1");
  assert.equal(nachweis.records[0].decision, "allow");
  assert.deepEqual(nachweis.records[0].reasons, ["OK"]);
  assert.equal(nachweis.records[0].intent.amount, "0.01");
  assert.equal(nachweis.records[0].intent.currency, "USDC");
  assert.equal(nachweis.records[0].intent.rail, "x402");
  assert.equal(nachweis.records[0].intent.payee.value, "x402.baseguard402.xyz");
  assert.equal(nachweis.records[0].intent.reference.resource, "https://x402.baseguard402.xyz/api/v1/kyb-check");
  assert.notEqual(nachweis.records[0].mandateId, DEMO_MANDATE);
  assert.notEqual(nachweis.records[0].intentHash, DEMO_INTENT);
  assert.equal(d.baseguard402_decision_receipt.payload.mandate_id, nachweis.records[0].mandateId);
  assert.equal(d.baseguard402_decision_receipt.payload.intent_hash, nachweis.records[0].intentHash);
  assert.equal(d.baseguard402_decision_receipt.payload.requirement_digest, d.selected_requirement_digest);
  const nested = verifyNachweis(nachweis, { serverKey: nachweis.server });
  assert.equal(nested.ok, true, JSON.stringify(nested, null, 2));
  assert.equal(nested.exportProof, "OK");
  assert.equal(nested.records[0].intentHash, "OK");
  assert.equal(nested.records[0].signature, "OK");
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.nachweis, "OK");
  assert.equal(r.intentHash, "MATCH");
  assert.equal(r.composedDecision, "allow");
  assertInteropCli(AGENTKIT_DIR, "bundle-allow.json", "verify-allow.json", true, d.server);
  const text = runCli(interopPath(AGENTKIT_DIR, "bundle-allow.json"), d.server);
  assert.equal(text.status, 0, text.stderr);
  assert.equal(text.stdout.trim().split("\n").at(-1), "VERIFIED");
});

test("agentkit #1748 four-eyes bundle uses nachweis/v1 step_up and FOUR_EYES_REQUIRED", () => {
  const d = interop(AGENTKIT_DIR, "bundle-four-eyes-stepup.json");
  const nachweis = d.prokura_nachweis_record;
  assert.equal(d.vector, "step_up");
  assert.equal(nachweis.records[0].decision, "step_up");
  assert.deepEqual(nachweis.records[0].reasons, ["FOUR_EYES_REQUIRED"]);
  assert.equal(nachweis.records[0].gateState.stepUpApproved, false);
  assert.notEqual(nachweis.records[0].mandateId, DEMO_MANDATE);
  assert.notEqual(nachweis.records[0].intentHash, DEMO_INTENT);
  assert.equal(d.baseguard402_decision_receipt.payload.intent_hash, nachweis.records[0].intentHash);
  const nested = verifyNachweis(nachweis, { serverKey: nachweis.server });
  assert.equal(nested.ok, true, JSON.stringify(nested, null, 2));
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, true, JSON.stringify(r, null, 2));
  assert.equal(r.composedDecision, "step_up");
  assert.equal(r.nachweisDecision, "step_up");
  assertInteropCli(AGENTKIT_DIR, "bundle-four-eyes-stepup.json", "verify-four-eyes-stepup.json", true, d.server);
});

test("agentkit #1748 tampered intent is rejected while the nested nachweis still verifies", () => {
  const allow = interop(AGENTKIT_DIR, "bundle-allow.json");
  const d = interop(AGENTKIT_DIR, "bundle-tampered-intent.json");
  const nachweis = d.prokura_nachweis_record;
  assert.equal(d.vector, "tampered-intent");
  assert.equal(d.baseguard402_decision_receipt.signature, allow.baseguard402_decision_receipt.signature);
  assert.notEqual(nachweis.records[0].intentHash, allow.prokura_nachweis_record.records[0].intentHash);
  assert.notEqual(nachweis.records[0].intentHash, d.baseguard402_decision_receipt.payload.intent_hash);
  const nested = verifyNachweis(nachweis, { serverKey: nachweis.server });
  assert.equal(nested.ok, true, JSON.stringify(nested, null, 2));
  const r = verifyAny(d, { serverKey: d.server });
  assert.equal(r.ok, false);
  assert.equal(r.nachweis, "OK");
  assert.equal(r.intentHash, "MISMATCH");
  assert.deepEqual(r.errors, ["INTENT_HASH_MISMATCH"]);
  assertInteropCli(AGENTKIT_DIR, "bundle-tampered-intent.json", "verify-tampered-intent.json", false, d.server);
});
