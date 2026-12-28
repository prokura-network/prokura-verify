"""Offline checks for ACP approved-state binding, ACP evidence links, x402 signed delivery receipts, and the agentkit #1748 BaseGuard402 pre-flight binding.

These documents are synthetic interop vectors. The checks recompute RFC 8785
canonical bytes, SHA-256 hashes, Ed25519 signatures and hash-chain links.
They do not charge, settle, or decide a checkout.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Set, Union

from . import GENESIS, canonicalize, did_key_to_ed25519, ed25519_ok

PinnedKeys = Union[str, List[str], None]

RECEIPT_SIGN_FIELDS = (
    "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp", "reason", "prev_hash",
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prefixed(hex_digest: str) -> str:
    return "sha256:" + hex_digest


def _is_obj(v: Any) -> bool:
    return isinstance(v, dict)


def _pub_of(did: Any) -> Optional[bytes]:
    if not isinstance(did, str):
        return None
    try:
        return did_key_to_ed25519(did)
    except (ValueError, TypeError):
        return None


def _pinned_set(p: PinnedKeys) -> Optional[Set[str]]:
    if p is None or p == []:
        return None
    keys = [p] if isinstance(p, str) else list(p)
    return {k.split("#", 1)[0] for k in keys}


def _pin_check(did: Any, pinned: Optional[Set[str]], role: str) -> Optional[str]:
    if not pinned:
        return None
    if not isinstance(did, str) or did.split("#", 1)[0] not in pinned:
        return f"FAIL ({did} is not a pinned {role} key)"
    return None


def _without_sigs(obj: Dict[str, Any], keys: List[str]) -> Dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in keys}


def _hash_state(state: Any) -> Optional[Dict[str, str]]:
    try:
        canonical = canonicalize(state)
    except (TypeError, ValueError):
        return None
    return {"canonical": canonical, "hash": _prefixed(_sha256_hex(canonical.encode("utf-8")))}


def _verify_jcs_sig(did: Any, sig: Any, value: Any) -> bool:
    pub = _pub_of(did)
    if pub is None:
        return False
    try:
        msg = canonicalize(value).encode("utf-8")
    except (TypeError, ValueError):
        return False
    return ed25519_ok(pub, sig if isinstance(sig, str) else None, msg)


def verify_acp_approved_state_binding(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Recompute the approved-state digest and check buyer and seller signatures."""
    warnings: List[str] = []
    pinned = _pinned_set(server_key)
    doc = doc if isinstance(doc, dict) else {}
    vector = doc.get("vector")
    approved = _hash_state(doc.get("approved_state"))
    canonical_ok = bool(approved) and doc.get("canonical") == approved["canonical"]
    hash_ok = bool(approved) and doc.get("approved_state_hash") == approved["hash"]

    buyer_signature = "NOT_CHECKED"
    live_session_hash = "NOT_CHECKED"
    binding = "NOT_CHECKED"
    outcome = "NOT_CHECKED"
    seller_signature = "NOT_CHECKED"
    charged = None
    recalculated = None

    if vector != "canonical-state":
        buyer_signature = "OK" if _verify_jcs_sig(doc.get("buyer"), doc.get("buyer_signature"), doc.get("approved_state")) else "FAIL"
        live = _hash_state(doc.get("live_session"))
        live_stored_ok = bool(live) and doc.get("live_session_canonical") == live["canonical"] and doc.get("live_session_hash") == live["hash"]
        live_session_hash = "OK" if live_stored_ok else "FAIL"
        hashes_match = bool(approved) and bool(live) and approved["hash"] == live["hash"]
        binding = "MATCH" if hashes_match else "MISMATCH"

        if vector == "match":
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else None
            charged = complete.get("charged") if complete and isinstance(complete.get("charged"), bool) else None
            recalculated = complete.get("recalculated") if complete and isinstance(complete.get("recalculated"), bool) else None
            fields_ok = bool(complete) and complete.get("charged") is True and complete.get("recalculated") is False \
                and complete.get("approved_state_hash") == doc.get("approved_state_hash") \
                and complete.get("live_session_hash") == doc.get("live_session_hash") and hashes_match
            outcome = "OK" if fields_ok else "FAIL"
            seller_signature = "OK" if complete and _verify_jcs_sig(doc.get("seller"), complete.get("signature"), _without_sigs(complete, ["signature"])) else "FAIL"
        elif vector == "refusal":
            refusal = doc.get("refusal") if _is_obj(doc.get("refusal")) else None
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else {}
            charged = refusal.get("charged") if refusal and isinstance(refusal.get("charged"), bool) else complete.get("charged")
            recalculated = refusal.get("recalculated") if refusal and isinstance(refusal.get("recalculated"), bool) else complete.get("recalculated")
            fields_ok = bool(refusal) and refusal.get("charged") is False and refusal.get("recalculated") is False \
                and refusal.get("approved_state_hash") == (approved["hash"] if approved else doc.get("approved_state_hash")) \
                and refusal.get("live_session_hash") == (live["hash"] if live else doc.get("live_session_hash")) \
                and refusal.get("approved_state_hash") != refusal.get("live_session_hash") \
                and not hashes_match \
                and complete.get("charged") is False and complete.get("recalculated") is False
            outcome = "OK" if fields_ok else "FAIL"
            seller_signature = "OK" if refusal and _verify_jcs_sig(doc.get("seller"), refusal.get("signature"), _without_sigs(refusal, ["signature"])) else "FAIL"
        elif vector == "claimed-match":
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else None
            charged = complete.get("charged") if complete and isinstance(complete.get("charged"), bool) else None
            recalculated = complete.get("recalculated") if complete and isinstance(complete.get("recalculated"), bool) else None
            outcome = "OK" if hashes_match and complete and complete.get("charged") is True else "FAIL"
            seller_signature = "OK" if complete and _verify_jcs_sig(doc.get("seller"), complete.get("signature"), _without_sigs(complete, ["signature"])) else "FAIL"
            if not hashes_match:
                binding = "MISMATCH"
        else:
            outcome = "FAIL"
            warnings.append(f"unknown vector {vector!r}")

    seller_did = doc.get("seller", doc.get("server"))
    seller_pin = None if seller_did is None else _pin_check(seller_did, pinned, "seller")
    if pinned and isinstance(seller_did, str) and seller_did.split("#", 1)[0] not in pinned:
        warnings.append("seller key is not in the pinned set")

    checks = [canonical_ok, hash_ok]
    if vector != "canonical-state":
        checks.extend([
            buyer_signature == "OK",
            live_session_hash == "OK",
            outcome == "OK",
            seller_signature == "OK",
        ])
        if vector == "match":
            checks.append(binding == "MATCH")
        if vector in ("refusal", "claimed-match"):
            checks.append(binding == "MISMATCH")
        if vector == "claimed-match":
            checks.append(False)
    if seller_pin:
        checks.append(False)

    ok = all(checks)
    report: Dict[str, Any] = {
        "kind": "acp-approved-state-binding",
        "format": doc.get("format"),
        "vector": vector,
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "canonical": "OK" if canonical_ok else "FAIL",
        "approvedStateHash": "OK" if hash_ok else "FAIL",
        "buyerSignature": buyer_signature,
        "liveSessionHash": live_session_hash,
        "binding": binding,
        "outcome": outcome,
        "sellerSignature": seller_signature,
        "charged": charged,
        "recalculated": recalculated,
        "warnings": warnings,
    }
    if seller_pin:
        report["serverKey"] = seller_pin
    return report


def _receipt_sign_body(r: Dict[str, Any]) -> Dict[str, Any]:
    return {k: r.get(k) for k in RECEIPT_SIGN_FIELDS}


def _payload_hash(payload: Any) -> Optional[str]:
    if payload is None:
        return None
    try:
        return _prefixed(_sha256_hex(canonicalize(payload).encode("utf-8")))
    except (TypeError, ValueError):
        return None


def _body_hash(body: Any) -> Optional[str]:
    if body is None:
        return None
    if not isinstance(body, str):
        return None
    return _prefixed(_sha256_hex(body.encode("utf-8")))


def verify_x402_signed_delivery_receipt(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Verify an append-only hash-chained log of seller-signed delivery and refusal receipts."""
    warnings: List[str] = []
    doc = doc if isinstance(doc, dict) else {}
    pinned = _pinned_set(server_key)
    seller_pin = _pin_check(doc.get("seller", doc.get("server")), pinned, "seller")
    lst = doc.get("receipts") if isinstance(doc.get("receipts"), list) else []
    receipts: List[Dict[str, Any]] = []
    prev = GENESIS
    chain_ok = len(lst) > 0
    if not lst:
        warnings.append("receipt log is empty")

    for i, raw in enumerate(lst):
        r = raw if isinstance(raw, dict) else {}
        expected_payload = _payload_hash(r.get("payment_payload"))
        body = r.get("response_body")
        expected_body = None if body is None else _body_hash(body)
        payload_ok = expected_payload is not None and r.get("payment_payload_hash") == expected_payload
        if body is None:
            body_ok = r.get("response_body_hash") is None
        else:
            body_ok = expected_body is not None and r.get("response_body_hash") == expected_body
        sign_body = _receipt_sign_body(r)
        chain_body = {**sign_body, "seller_signature": r.get("seller_signature"), "buyer_signature": r.get("buyer_signature")}
        try:
            recomputed = _sha256_hex(canonicalize(chain_body).encode("utf-8"))
        except (TypeError, ValueError):
            recomputed = ""
        hash_ok = isinstance(r.get("hash"), str) and r.get("hash") == recomputed
        prev_ok = r.get("prev_hash") == prev
        seller_ok = _verify_jcs_sig(doc.get("seller"), r.get("seller_signature"), sign_body)
        buyer_ok = "ABSENT"
        if r.get("buyer_signature") is not None:
            buyer_ok = "OK" if _verify_jcs_sig(doc.get("buyer"), r.get("buyer_signature"), sign_body) else "FAIL"
        kind_ok = r.get("kind") in ("delivery", "refusal")
        refusal_ok = r.get("kind") != "refusal" or r.get("reason") in ("timeout", "payload_mismatch", "policy_block")
        delivery_ok = r.get("kind") != "delivery" or (isinstance(r.get("response_body"), str) and r.get("reason") is None)
        if not prev_ok or not hash_ok:
            chain_ok = False
        receipts.append({
            "index": i,
            "kind": r.get("kind"),
            "hash": "OK" if hash_ok else "FAIL",
            "prevHash": "OK" if prev_ok else "FAIL",
            "paymentPayloadHash": "OK" if payload_ok else "FAIL",
            "responseBodyHash": "OK" if body_ok else "FAIL",
            "sellerSignature": "OK" if seller_ok else "FAIL",
            "buyerSignature": buyer_ok,
        })
        if not kind_ok or not refusal_ok or not delivery_ok or not payload_ok or not body_ok or not seller_ok or buyer_ok == "FAIL":
            chain_ok = False
        prev = r.get("hash") if isinstance(r.get("hash"), str) else ""

    ok = chain_ok and not seller_pin
    report: Dict[str, Any] = {
        "kind": "x402-signed-delivery-receipt",
        "format": doc.get("format"),
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "chain": "OK" if chain_ok else "FAIL",
        "receipts": receipts,
        "warnings": warnings,
    }
    if seller_pin:
        report["serverKey"] = seller_pin
    return report


def _digest_octets(octets: Any) -> Optional[str]:
    if not isinstance(octets, str):
        return None
    return _prefixed(_sha256_hex(octets.encode("utf-8")))


def _parse_octets(octets: Any) -> Any:
    if not isinstance(octets, str):
        return None
    try:
        return json.loads(octets)
    except (TypeError, ValueError):
        return None


def verify_acp_evidence_links(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Check carried-octet record_digest, nachweis/v1, deal_id, terms_digest and settled line."""
    from . import verify_nachweis

    warnings: List[str] = []
    doc = doc if isinstance(doc, dict) else {}
    pinned = _pinned_set(server_key)
    vector = doc.get("vector")
    session = doc.get("checkout_session") if _is_obj(doc.get("checkout_session")) else {}
    session_evidence = session.get("evidence") if _is_obj(session.get("evidence")) else {}
    order_event = doc.get("order_event") if _is_obj(doc.get("order_event")) else None
    order_evidence = order_event.get("evidence") if order_event and _is_obj(order_event.get("evidence")) else None
    complete = session.get("complete") if _is_obj(session.get("complete")) else None

    carried = _digest_octets(doc.get("record_octets"))
    cited = session_evidence.get("record_digest") if isinstance(session_evidence.get("record_digest"), str) else None
    order_digest_ok = (not order_event) or (order_evidence is not None and order_evidence.get("record_digest") == carried)
    record_digest = "OK" if carried and cited == carried and order_digest_ok else "FAIL"

    terms_digest = "ABSENT"
    if "terms_digest" in session_evidence or "terms_octets" in doc:
        terms_carried = _digest_octets(doc.get("terms_octets"))
        terms_digest = "OK" if terms_carried and session_evidence.get("terms_digest") == terms_carried else "FAIL"

    session_deal = session_evidence.get("deal_id")
    deal_id = "MATCH" if isinstance(session_deal, str) and session_deal and (
        not order_event or (order_evidence is not None and order_evidence.get("deal_id") == session_deal)
    ) else "MISMATCH"

    parsed = _parse_octets(doc.get("record_octets"))
    nachweis_ok = False
    if parsed is not None:
        try:
            nachweis_ok = bool(verify_nachweis(parsed, server_key if server_key is not None else doc.get("server")).get("ok"))
        except (TypeError, ValueError, KeyError):
            nachweis_ok = False
    nachweis = "OK" if nachweis_ok else "FAIL"
    rec = parsed.get("records")[0] if isinstance(parsed, dict) and isinstance(parsed.get("records"), list) and parsed.get("records") else None
    decision = rec.get("decision") if isinstance(rec, dict) else None
    order = "PRESENT" if order_event else "ABSENT"
    if complete and isinstance(complete.get("charged"), bool):
        charged = complete.get("charged")
    elif order_event:
        charged = True
    else:
        charged = None

    settled_line = "NOT_CHECKED"
    terms = doc.get("approved_terms") if _is_obj(doc.get("approved_terms")) else None
    if vector != "refused-complete" and terms and isinstance(rec, dict):
        settled_line = "MATCH" if rec.get("amount") == terms.get("amount") and rec.get("currency") == terms.get("currency") else "MISMATCH"

    link = "MATCH" if record_digest == "OK" and deal_id == "MATCH" else "MISMATCH"
    server_pin = _pin_check(doc.get("server"), pinned, "server")
    if pinned and isinstance(doc.get("server"), str) and doc.get("server").split("#", 1)[0] not in pinned:
        warnings.append("server key is not in the pinned set")

    ok = False
    if vector == "allow-settled":
        ok = (
            record_digest == "OK" and terms_digest == "OK" and nachweis == "OK"
            and deal_id == "MATCH" and link == "MATCH" and settled_line == "MATCH"
            and order == "PRESENT" and decision == "allow" and charged is not False
        )
    elif vector == "refused-complete":
        ok = (
            record_digest == "OK" and nachweis == "OK" and deal_id == "MATCH"
            and link == "MATCH" and order == "ABSENT" and decision == "deny"
            and charged is False and terms_digest in ("OK", "ABSENT")
        )
    elif vector in ("reserialized-mismatch", "tampered-record-digest", "settled-amount-mismatch"):
        ok = False
    else:
        warnings.append(f"unknown vector {vector!r}")
    if server_pin:
        ok = False

    report: Dict[str, Any] = {
        "kind": "acp-evidence-links",
        "format": doc.get("format"),
        "vector": vector,
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "recordDigest": record_digest,
        "termsDigest": terms_digest,
        "nachweis": nachweis,
        "dealId": deal_id,
        "link": link,
        "settledLine": settled_line,
        "order": order,
        "decision": decision,
        "charged": charged,
        "warnings": warnings,
    }
    if server_pin:
        report["serverKey"] = server_pin
    return report


def _hex_sig_to_b64url(sig: Any) -> Optional[str]:
    if not isinstance(sig, str) or len(sig) != 128:
        return None
    try:
        raw = bytes.fromhex(sig)
    except ValueError:
        return None
    if len(raw) != 64:
        return None
    import base64
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _raw_pub_from_hex(hex_key: Any) -> Optional[bytes]:
    if not isinstance(hex_key, str) or len(hex_key) != 64:
        return None
    try:
        raw = bytes.fromhex(hex_key)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def verify_agentkit_1748_baseguard402(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Check a BaseGuard402 x402-decision-v1 receipt against a nested nachweis/v1 export."""
    from . import verify_nachweis

    warnings: List[str] = []
    errors: List[str] = []
    doc = doc if isinstance(doc, dict) else {}
    pinned = _pinned_set(server_key)
    vector = doc.get("vector")
    nachweis_doc = doc.get("prokura_nachweis_record") if isinstance(doc.get("prokura_nachweis_record"), dict) else None
    receipt = doc.get("baseguard402_decision_receipt") if isinstance(doc.get("baseguard402_decision_receipt"), dict) else None
    payload = receipt.get("payload") if receipt and isinstance(receipt.get("payload"), dict) else None
    offer = doc.get("x402_offer") if isinstance(doc.get("x402_offer"), dict) else None
    server = (nachweis_doc or {}).get("server", doc.get("server"))
    server_pin = _pin_check(server, pinned, "server")

    nachweis_ok = False
    nachweis_decision = None
    nachweis_mandate = None
    nachweis_intent = None
    rec = None
    if nachweis_doc:
        try:
            report = verify_nachweis(nachweis_doc, server_key if server_key is not None else server)
            nachweis_ok = report.get("ok") is True
            records = nachweis_doc.get("records") if isinstance(nachweis_doc.get("records"), list) else []
            rec = records[0] if records and isinstance(records[0], dict) else None
            if rec:
                nachweis_decision = rec.get("decision")
                nachweis_mandate = rec.get("mandateId")
                nachweis_intent = rec.get("intentHash")
        except (TypeError, ValueError, KeyError):
            nachweis_ok = False
    if not nachweis_ok:
        errors.append("NACHWEIS_NOT_VERIFIED")

    payload_digest = "FAIL"
    baseguard_signature = "FAIL"
    if payload and receipt:
        try:
            canonical = canonicalize(payload)
            digest = _sha256_hex(canonical.encode("utf-8"))
            payload_digest = "OK" if receipt.get("payload_digest") == digest else "FAIL"
            pub = _raw_pub_from_hex(receipt.get("signer_public_key"))
            sig = _hex_sig_to_b64url(receipt.get("signature"))
            baseguard_signature = "OK" if pub and sig and ed25519_ok(pub, sig, canonical.encode("utf-8")) else "FAIL"
        except (TypeError, ValueError):
            payload_digest = "FAIL"
            baseguard_signature = "FAIL"
    if payload_digest != "OK":
        errors.append("PAYLOAD_DIGEST_MISMATCH")
    if baseguard_signature != "OK":
        errors.append("BASEGUARD_SIGNATURE_FAIL")

    requirement_digest = "FAIL"
    accepts = offer.get("accepts") if offer and isinstance(offer.get("accepts"), list) else []
    if offer and accepts and isinstance(accepts[0], dict) and payload:
        try:
            recomputed = _sha256_hex(canonicalize({**accepts[0], "x402Version": offer.get("x402Version")}).encode("utf-8"))
            cited = doc.get("selected_requirement_digest") if isinstance(doc.get("selected_requirement_digest"), str) else None
            requirement_digest = "OK" if recomputed == cited and payload.get("requirement_digest") == recomputed else "FAIL"
        except (TypeError, ValueError):
            requirement_digest = "FAIL"
    if requirement_digest != "OK":
        errors.append("REQUIREMENT_DIGEST_MISMATCH")

    mandate_id = "MATCH" if payload and nachweis_mandate == payload.get("mandate_id") else "MISMATCH"
    if mandate_id != "MATCH":
        errors.append("MANDATE_ID_MISMATCH")
    intent_hash_join = "MATCH" if payload and nachweis_intent == payload.get("intent_hash") else "MISMATCH"
    if intent_hash_join != "MATCH":
        errors.append("INTENT_HASH_MISMATCH")

    composed_decision = nachweis_decision
    if vector == "allow" and composed_decision != "allow":
        errors.append("COMPOSED_DECISION_MISMATCH")
    if vector == "step_up":
        if composed_decision != "step_up":
            errors.append("COMPOSED_DECISION_MISMATCH")
        reasons = rec.get("reasons") if rec else None
        if not rec or rec.get("decision") != "step_up" or not isinstance(reasons, list) or not reasons or reasons[0] != "FOUR_EYES_REQUIRED":
            errors.append("NACHWEIS_STEP_UP_TOKENS")
    if vector == "tampered-intent" and intent_hash_join == "MATCH":
        errors.append("EXPECTED_INTENT_HASH_MISMATCH")
    if vector not in ("allow", "step_up", "tampered-intent"):
        warnings.append(f"unknown vector {vector!r}")
        errors.append("UNKNOWN_VECTOR")

    ok = not errors and not server_pin

    report_errors = errors
    if vector == "tampered-intent" and intent_hash_join == "MISMATCH" and nachweis_ok:
        report_errors = ["INTENT_HASH_MISMATCH"]

    report: Dict[str, Any] = {
        "kind": "agentkit-1748-baseguard402-preflight-binding",
        "format": doc.get("format"),
        "vector": vector,
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "nachweis": "OK" if nachweis_ok else "FAIL",
        "nachweisDecision": nachweis_decision,
        "baseguardSignature": baseguard_signature,
        "payloadDigest": payload_digest,
        "requirementDigest": requirement_digest,
        "mandateId": mandate_id,
        "intentHash": intent_hash_join,
        "composedDecision": composed_decision,
        "errors": report_errors,
        "warnings": warnings,
    }
    if server_pin:
        report["serverKey"] = server_pin
    return report

