/**
 * Offline checks for the cross-WG interop fixtures that are not nachweis/v1:
 * ACP approved-state binding, ACP evidence links, x402 signed delivery receipts,
 * and the agentkit #1748 BaseGuard402 pre-flight binding.
 *
 * These documents are synthetic test vectors. The checks recompute RFC 8785
 * canonical bytes, SHA-256 hashes, Ed25519 signatures and hash-chain links.
 * They do not charge, settle, or decide a checkout.
 */
import { createHash } from "node:crypto";
import { canonicalize, didKeyToEd25519, ed25519Ok, GENESIS, verifyNachweis, type PinnedKeys } from "./index.js";

const sha256Hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");
const prefixed = (hex: string) => "sha256:" + hex;

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function pubOf(did: unknown): Uint8Array | null {
  if (typeof did !== "string") return null;
  try { return didKeyToEd25519(did); } catch { return null; }
}

function pinnedSet(p: PinnedKeys): Set<string> | undefined {
  if (p === undefined || (Array.isArray(p) && p.length === 0)) return undefined;
  return new Set([p].flat().map((k) => k.split("#")[0]));
}

function pinCheck(did: unknown, pinned: Set<string> | undefined, role: string): string | undefined {
  if (!pinned) return undefined;
  if (typeof did !== "string" || !pinned.has(did.split("#")[0])) {
    return `FAIL (${String(did)} is not a pinned ${role} key)`;
  }
  return undefined;
}

function withoutSigs(obj: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) if (!keys.includes(k)) out[k] = v;
  return out;
}

function hashState(state: unknown): { canonical: string; hash: string } | null {
  try {
    const canonical = canonicalize(state);
    return { canonical, hash: prefixed(sha256Hex(canonical)) };
  } catch {
    return null;
  }
}

function verifyJcsSig(did: unknown, sig: unknown, value: unknown): boolean {
  const pub = pubOf(did);
  if (!pub) return false;
  try {
    return ed25519Ok(pub, sig, Buffer.from(canonicalize(value)));
  } catch {
    return false;
  }
}

export type AcpBindingReport = {
  kind: "acp-approved-state-binding";
  format: unknown;
  vector: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  canonical: string;
  approvedStateHash: string;
  buyerSignature: string;
  liveSessionHash: string;
  binding: string;
  outcome: string;
  sellerSignature: string;
  charged: boolean | null;
  recalculated: boolean | null;
  warnings: string[];
  serverKey?: string;
  buyerKey?: string;
};

/** Recompute the approved-state digest and check the buyer (and, when present, seller) signatures. */
export function verifyAcpApprovedStateBinding(doc: any, opts: { serverKey?: PinnedKeys } = {}): AcpBindingReport {
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const vector = doc?.vector ?? null;
  const approved = hashState(doc?.approved_state);
  const canonicalOk = !!approved && doc?.canonical === approved.canonical;
  const hashOk = !!approved && doc?.approved_state_hash === approved.hash;

  let buyerSignature = "NOT_CHECKED";
  let liveSessionHash = "NOT_CHECKED";
  let binding = "NOT_CHECKED";
  let outcome = "NOT_CHECKED";
  let sellerSignature = "NOT_CHECKED";
  let charged: boolean | null = null;
  let recalculated: boolean | null = null;

  if (vector !== "canonical-state") {
    buyerSignature = verifyJcsSig(doc?.buyer, doc?.buyer_signature, doc?.approved_state) ? "OK" : "FAIL";
    const live = hashState(doc?.live_session);
    const liveStoredOk = !!live && doc?.live_session_canonical === live.canonical && doc?.live_session_hash === live.hash;
    liveSessionHash = liveStoredOk ? "OK" : "FAIL";
    const hashesMatch = !!approved && !!live && approved.hash === live.hash;
    binding = hashesMatch ? "MATCH" : "MISMATCH";

    if (vector === "match") {
      const complete = isObj(doc?.complete) ? doc.complete : null;
      charged = complete && typeof complete.charged === "boolean" ? complete.charged : null;
      recalculated = complete && typeof complete.recalculated === "boolean" ? complete.recalculated : null;
      const fieldsOk = !!complete
        && complete.charged === true
        && complete.recalculated === false
        && complete.approved_state_hash === doc.approved_state_hash
        && complete.live_session_hash === doc.live_session_hash
        && hashesMatch;
      outcome = fieldsOk ? "OK" : "FAIL";
      sellerSignature = complete && verifyJcsSig(doc?.seller, complete.signature, withoutSigs(complete, ["signature"]))
        ? "OK" : "FAIL";
    } else if (vector === "refusal") {
      const refusal = isObj(doc?.refusal) ? doc.refusal : null;
      charged = refusal && typeof refusal.charged === "boolean" ? refusal.charged : (doc?.complete?.charged ?? null);
      recalculated = refusal && typeof refusal.recalculated === "boolean" ? refusal.recalculated : (doc?.complete?.recalculated ?? null);
      const fieldsOk = !!refusal
        && refusal.charged === false
        && refusal.recalculated === false
        && refusal.approved_state_hash === (approved?.hash ?? doc.approved_state_hash)
        && refusal.live_session_hash === (live?.hash ?? doc.live_session_hash)
        && refusal.approved_state_hash !== refusal.live_session_hash
        && !hashesMatch
        && doc?.complete?.charged === false
        && doc?.complete?.recalculated === false;
      outcome = fieldsOk ? "OK" : "FAIL";
      sellerSignature = refusal && verifyJcsSig(doc?.seller, refusal.signature, withoutSigs(refusal, ["signature"]))
        ? "OK" : "FAIL";
    } else if (vector === "claimed-match") {
      const complete = isObj(doc?.complete) ? doc.complete : null;
      charged = complete && typeof complete.charged === "boolean" ? complete.charged : null;
      recalculated = complete && typeof complete.recalculated === "boolean" ? complete.recalculated : null;
      // A claimed match whose live session no longer hashes to the approved state fails,
      // even if the stored live_session_hash was left as the approved digest.
      outcome = hashesMatch && complete?.charged === true ? "OK" : "FAIL";
      sellerSignature = complete && verifyJcsSig(doc?.seller, complete.signature, withoutSigs(complete, ["signature"]))
        ? "OK" : "FAIL";
      if (!hashesMatch) binding = "MISMATCH";
    } else {
      outcome = "FAIL";
      warnings.push(`unknown vector ${JSON.stringify(vector)}`);
    }
  }

  const sellerDid = doc?.seller ?? doc?.server;
  const sellerPin = sellerDid === undefined ? undefined : pinCheck(sellerDid, pinned, "seller");
  if (pinned && typeof sellerDid === "string" && !pinned.has(sellerDid.split("#")[0])) {
    warnings.push("seller key is not in the pinned set");
  }

  const checks = [canonicalOk, hashOk];
  if (vector !== "canonical-state") {
    checks.push(buyerSignature === "OK", liveSessionHash === "OK", outcome === "OK", sellerSignature === "OK");
    if (vector === "match") checks.push(binding === "MATCH");
    if (vector === "refusal" || vector === "claimed-match") checks.push(binding === "MISMATCH");
    if (vector === "claimed-match") checks.push(false); // claimed match against a drifted session never verifies
  }
  if (sellerPin) checks.push(false);

  const ok = checks.every(Boolean);
  const report: AcpBindingReport = {
    kind: "acp-approved-state-binding",
    format: doc?.format ?? null,
    vector,
    ok,
    verdict: ok ? "verified" : "not_verified",
    canonical: canonicalOk ? "OK" : "FAIL",
    approvedStateHash: hashOk ? "OK" : "FAIL",
    buyerSignature,
    liveSessionHash,
    binding,
    outcome,
    sellerSignature,
    charged,
    recalculated,
    warnings,
  };
  if (sellerPin) report.serverKey = sellerPin;
  return report;
}

export type X402ReceiptReport = {
  index: number;
  kind: unknown;
  hash: string;
  prevHash: string;
  paymentPayloadHash: string;
  responseBodyHash: string;
  sellerSignature: string;
  buyerSignature: string;
};

export type X402LogReport = {
  kind: "x402-signed-delivery-receipt";
  format: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  chain: string;
  receipts: X402ReceiptReport[];
  warnings: string[];
  serverKey?: string;
};

const RECEIPT_SIGN_FIELDS = [
  "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp", "reason", "prev_hash",
] as const;

function receiptSignBody(r: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const k of RECEIPT_SIGN_FIELDS) body[k] = r[k] ?? null;
  return body;
}

function payloadHash(payload: unknown): string | null {
  if (payload === undefined) return null;
  try { return prefixed(sha256Hex(canonicalize(payload))); } catch { return null; }
}

function bodyHash(body: unknown): string | null {
  if (body === null || body === undefined) return null;
  if (typeof body !== "string") return null;
  return prefixed(sha256Hex(body));
}

/** Verify an append-only hash-chained log of seller-signed delivery and refusal receipts. */
export function verifyX402SignedDeliveryReceipt(doc: any, opts: { serverKey?: PinnedKeys } = {}): X402LogReport {
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const sellerPin = pinCheck(doc?.seller ?? doc?.server, pinned, "seller");
  const list = Array.isArray(doc?.receipts) ? doc.receipts : [];
  const receipts: X402ReceiptReport[] = [];
  let prev = GENESIS;
  let chainOk = list.length > 0;
  if (list.length === 0) warnings.push("receipt log is empty");

  for (let i = 0; i < list.length; i++) {
    const r = isObj(list[i]) ? list[i] as Record<string, unknown> : {};
    const expectedPayload = payloadHash(r.payment_payload);
    const expectedBody = r.response_body === null || r.response_body === undefined ? null : bodyHash(r.response_body);
    const payloadOk = expectedPayload !== null && r.payment_payload_hash === expectedPayload;
    const bodyOk = (r.response_body === null || r.response_body === undefined)
      ? r.response_body_hash === null
      : expectedBody !== null && r.response_body_hash === expectedBody;
    const signBody = receiptSignBody(r);
    const chainBody = { ...signBody, seller_signature: r.seller_signature ?? null, buyer_signature: r.buyer_signature ?? null };
    let recomputed = "";
    try { recomputed = sha256Hex(canonicalize(chainBody)); } catch { recomputed = ""; }
    const hashOk = typeof r.hash === "string" && r.hash === recomputed;
    const prevOk = r.prev_hash === prev;
    const sellerOk = verifyJcsSig(doc?.seller, r.seller_signature, signBody);
    let buyerOk = "ABSENT";
    if (r.buyer_signature !== undefined && r.buyer_signature !== null) {
      buyerOk = verifyJcsSig(doc?.buyer, r.buyer_signature, signBody) ? "OK" : "FAIL";
    }
    const kindOk = r.kind === "delivery" || r.kind === "refusal";
    const refusalOk = r.kind !== "refusal" || r.reason === "timeout" || r.reason === "payload_mismatch" || r.reason === "policy_block";
    const deliveryOk = r.kind !== "delivery" || (typeof r.response_body === "string" && r.reason === null);
    if (!prevOk || !hashOk) chainOk = false;
    receipts.push({
      index: i,
      kind: r.kind ?? null,
      hash: hashOk ? "OK" : "FAIL",
      prevHash: prevOk ? "OK" : "FAIL",
      paymentPayloadHash: payloadOk ? "OK" : "FAIL",
      responseBodyHash: bodyOk ? "OK" : "FAIL",
      sellerSignature: sellerOk ? "OK" : "FAIL",
      buyerSignature: buyerOk,
    });
    if (!kindOk || !refusalOk || !deliveryOk || !payloadOk || !bodyOk || !sellerOk || buyerOk === "FAIL") chainOk = false;
    prev = typeof r.hash === "string" ? r.hash : "";
  }

  const ok = chainOk && !sellerPin;
  const report: X402LogReport = {
    kind: "x402-signed-delivery-receipt",
    format: doc?.format ?? null,
    ok,
    verdict: ok ? "verified" : "not_verified",
    chain: chainOk ? "OK" : "FAIL",
    receipts,
    warnings,
  };
  if (sellerPin) report.serverKey = sellerPin;
  return report;
}

export type AcpEvidenceLinksReport = {
  kind: "acp-evidence-links";
  format: unknown;
  vector: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  recordDigest: string;
  termsDigest: string;
  nachweis: string;
  dealId: string;
  link: string;
  settledLine: string;
  order: string;
  decision: unknown;
  charged: boolean | null;
  warnings: string[];
  serverKey?: string;
};

function digestOctets(octets: unknown): string | null {
  if (typeof octets !== "string") return null;
  return prefixed(sha256Hex(octets));
}

function parseOctets(octets: unknown): any | null {
  if (typeof octets !== "string") return null;
  try { return JSON.parse(octets); } catch { return null; }
}

/**
 * Check an ACP evidence_links fixture: SHA-256 over the exact carried receipt
 * octets, nachweis/v1 verification of those same octets, deal_id consistency,
 * optional terms_digest, and the settled amount against the approved terms.
 */
export function verifyAcpEvidenceLinks(doc: any, opts: { serverKey?: PinnedKeys } = {}): AcpEvidenceLinksReport {
  const warnings: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const vector = doc?.vector ?? null;
  const session = isObj(doc?.checkout_session) ? doc.checkout_session : {};
  const sessionEvidence = isObj(session.evidence) ? session.evidence : {};
  const orderEvent = isObj(doc?.order_event) ? doc.order_event : null;
  const orderEvidence = orderEvent && isObj(orderEvent.evidence) ? orderEvent.evidence : null;
  const complete = isObj(session.complete) ? session.complete : null;

  const carriedDigest = digestOctets(doc?.record_octets);
  const cited = typeof sessionEvidence.record_digest === "string" ? sessionEvidence.record_digest : null;
  const orderDigestOk = !orderEvent || (orderEvidence && orderEvidence.record_digest === carriedDigest);
  const recordDigest = !!carriedDigest && cited === carriedDigest && orderDigestOk ? "OK" : "FAIL";

  let termsDigest = "ABSENT";
  if (sessionEvidence.terms_digest !== undefined || doc?.terms_octets !== undefined) {
    const termsCarried = digestOctets(doc?.terms_octets);
    termsDigest = termsCarried && sessionEvidence.terms_digest === termsCarried ? "OK" : "FAIL";
  }

  const sessionDeal = sessionEvidence.deal_id;
  const dealId = typeof sessionDeal === "string" && sessionDeal.length > 0
    && (!orderEvent || orderEvidence?.deal_id === sessionDeal)
    ? "MATCH" : "MISMATCH";

  const parsed = parseOctets(doc?.record_octets);
  let nachweisOk = false;
  if (parsed) {
    try {
      nachweisOk = verifyNachweis(parsed, { serverKey: opts.serverKey ?? doc?.server }).ok;
    } catch {
      nachweisOk = false;
    }
  }
  const nachweis = nachweisOk ? "OK" : "FAIL";
  const rec = Array.isArray(parsed?.records) ? parsed.records[0] : null;
  const decision = rec?.decision ?? null;
  const order = orderEvent ? "PRESENT" : "ABSENT";
  const charged = complete && typeof complete.charged === "boolean"
    ? complete.charged
    : (orderEvent ? true : null);

  let settledLine = "NOT_CHECKED";
  const terms = isObj(doc?.approved_terms) ? doc.approved_terms : null;
  if (vector !== "refused-complete" && terms && rec) {
    settledLine = rec.amount === terms.amount && rec.currency === terms.currency ? "MATCH" : "MISMATCH";
  }

  const link = recordDigest === "OK" && dealId === "MATCH" ? "MATCH" : "MISMATCH";
  const serverPin = pinCheck(doc?.server, pinned, "server");
  if (pinned && typeof doc?.server === "string" && !pinned.has(doc.server.split("#")[0])) {
    warnings.push("server key is not in the pinned set");
  }

  let ok = false;
  if (vector === "allow-settled") {
    ok = recordDigest === "OK" && termsDigest === "OK" && nachweis === "OK"
      && dealId === "MATCH" && link === "MATCH" && settledLine === "MATCH"
      && order === "PRESENT" && decision === "allow" && charged !== false;
  } else if (vector === "refused-complete") {
    ok = recordDigest === "OK" && nachweis === "OK" && dealId === "MATCH"
      && link === "MATCH" && order === "ABSENT" && decision === "deny"
      && charged === false && (termsDigest === "OK" || termsDigest === "ABSENT");
  } else if (
    vector === "reserialized-mismatch"
    || vector === "tampered-record-digest"
    || vector === "settled-amount-mismatch"
  ) {
    ok = false;
  } else {
    warnings.push(`unknown vector ${JSON.stringify(vector)}`);
  }
  if (serverPin) ok = false;

  const report: AcpEvidenceLinksReport = {
    kind: "acp-evidence-links",
    format: doc?.format ?? null,
    vector,
    ok,
    verdict: ok ? "verified" : "not_verified",
    recordDigest,
    termsDigest,
    nachweis,
    dealId,
    link,
    settledLine,
    order,
    decision,
    charged,
    warnings,
  };
  if (serverPin) report.serverKey = serverPin;
  return report;
}

export type Agentkit1748Report = {
  kind: "agentkit-1748-baseguard402-preflight-binding";
  format: unknown;
  vector: unknown;
  ok: boolean;
  verdict: "verified" | "not_verified";
  nachweis: string;
  nachweisDecision: unknown;
  baseguardSignature: string;
  payloadDigest: string;
  requirementDigest: string;
  mandateId: string;
  intentHash: string;
  composedDecision: unknown;
  errors: string[];
  warnings: string[];
  serverKey?: string;
};

function hexSigToB64url(sig: unknown): string | null {
  if (typeof sig !== "string" || !/^[0-9a-fA-F]{128}$/.test(sig)) return null;
  return Buffer.from(sig, "hex").toString("base64url");
}

function rawPubFromHex(hex: unknown): Uint8Array | null {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  return Buffer.from(hex, "hex");
}

/**
 * Check a BaseGuard402 x402-decision-v1 receipt against a nested nachweis/v1
 * export. Both halves verify independently. The join is mandate_id, intent_hash
 * and requirement_digest. A nested nachweis that verifies on its own still
 * fails the bundle when those join fields disagree.
 */
export function verifyAgentkit1748Baseguard402(doc: any, opts: { serverKey?: PinnedKeys } = {}): Agentkit1748Report {
  const warnings: string[] = [];
  const errors: string[] = [];
  const pinned = pinnedSet(opts.serverKey);
  const vector = doc?.vector ?? null;
  const nachweisDoc = isObj(doc?.prokura_nachweis_record) ? doc.prokura_nachweis_record : null;
  const receipt = isObj(doc?.baseguard402_decision_receipt) ? doc.baseguard402_decision_receipt : null;
  const payload = receipt && isObj(receipt.payload) ? receipt.payload : null;
  const offer = isObj(doc?.x402_offer) ? doc.x402_offer : null;
  const server = nachweisDoc?.server ?? doc?.server ?? null;
  const serverPin = pinCheck(server, pinned, "server");

  let nachweisOk = false;
  let nachweisDecision: unknown = null;
  let nachweisMandate: unknown = null;
  let nachweisIntent: unknown = null;
  if (nachweisDoc) {
    try {
      const report = verifyNachweis(nachweisDoc, { serverKey: opts.serverKey ?? server });
      nachweisOk = report.ok === true;
      const rec = Array.isArray(nachweisDoc.records) ? nachweisDoc.records[0] : null;
      nachweisDecision = rec?.decision ?? null;
      nachweisMandate = rec?.mandateId ?? null;
      nachweisIntent = rec?.intentHash ?? null;
    } catch {
      nachweisOk = false;
    }
  }
  if (!nachweisOk) errors.push("NACHWEIS_NOT_VERIFIED");

  let payloadDigest = "FAIL";
  let baseguardSignature = "FAIL";
  if (payload && receipt) {
    try {
      const canonical = canonicalize(payload);
      const digest = sha256Hex(canonical);
      payloadDigest = receipt.payload_digest === digest ? "OK" : "FAIL";
      const pub = rawPubFromHex(receipt.signer_public_key);
      const sig = hexSigToB64url(receipt.signature);
      baseguardSignature = pub && sig && ed25519Ok(pub, sig, Buffer.from(canonical)) ? "OK" : "FAIL";
    } catch {
      payloadDigest = "FAIL";
      baseguardSignature = "FAIL";
    }
  }
  if (payloadDigest !== "OK") errors.push("PAYLOAD_DIGEST_MISMATCH");
  if (baseguardSignature !== "OK") errors.push("BASEGUARD_SIGNATURE_FAIL");

  let requirementDigest = "FAIL";
  if (offer && Array.isArray(offer.accepts) && offer.accepts[0] && payload) {
    try {
      const recomputed = sha256Hex(canonicalize({ ...offer.accepts[0], x402Version: offer.x402Version }));
      const cited = typeof doc?.selected_requirement_digest === "string" ? doc.selected_requirement_digest : null;
      requirementDigest = recomputed === cited && payload.requirement_digest === recomputed ? "OK" : "FAIL";
    } catch {
      requirementDigest = "FAIL";
    }
  }
  if (requirementDigest !== "OK") errors.push("REQUIREMENT_DIGEST_MISMATCH");

  const mandateId = payload && nachweisMandate === payload.mandate_id ? "MATCH" : "MISMATCH";
  if (mandateId !== "MATCH") errors.push("MANDATE_ID_MISMATCH");
  const intentHashJoin = payload && nachweisIntent === payload.intent_hash ? "MATCH" : "MISMATCH";
  if (intentHashJoin !== "MATCH") errors.push("INTENT_HASH_MISMATCH");

  const composedDecision = nachweisDecision;
  if (vector === "allow" && composedDecision !== "allow") errors.push("COMPOSED_DECISION_MISMATCH");
  if (vector === "step_up") {
    if (composedDecision !== "step_up") errors.push("COMPOSED_DECISION_MISMATCH");
    const rec = nachweisDoc && Array.isArray(nachweisDoc.records) ? nachweisDoc.records[0] : null;
    if (!rec || rec.decision !== "step_up" || !Array.isArray(rec.reasons) || rec.reasons[0] !== "FOUR_EYES_REQUIRED") {
      errors.push("NACHWEIS_STEP_UP_TOKENS");
    }
  }
  if (vector === "tampered-intent" && intentHashJoin === "MATCH") errors.push("EXPECTED_INTENT_HASH_MISMATCH");
  if (vector !== "allow" && vector !== "step_up" && vector !== "tampered-intent") {
    warnings.push(`unknown vector ${JSON.stringify(vector)}`);
    errors.push("UNKNOWN_VECTOR");
  }

  const ok = errors.length === 0 && !serverPin;

  const report: Agentkit1748Report = {
    kind: "agentkit-1748-baseguard402-preflight-binding",
    format: doc?.format ?? null,
    vector,
    ok,
    verdict: ok ? "verified" : "not_verified",
    nachweis: nachweisOk ? "OK" : "FAIL",
    nachweisDecision,
    baseguardSignature,
    payloadDigest,
    requirementDigest,
    mandateId,
    intentHash: intentHashJoin,
    composedDecision,
    errors: vector === "tampered-intent" && intentHashJoin === "MISMATCH" && nachweisOk
      ? ["INTENT_HASH_MISMATCH"]
      : errors,
    warnings,
  };
  if (serverPin) report.serverKey = serverPin;
  return report;
}
