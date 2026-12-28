import hashlib
import json
import pathlib
import unicodedata

from prokura_verify import verify_any, verify_nachweis
from prokura_verify.__main__ import main

FIX = pathlib.Path(__file__).resolve().parents[3] / "fixtures" / "interop"


def fx(directory, name):
    return json.loads((FIX / directory / name).read_text(encoding="utf-8"))


def text(directory, name):
    return (FIX / directory / name).read_text(encoding="utf-8")


def _assert_cli_matches(directory, bundle, verify_file, expect_ok, capsys):
    doc = fx(directory, bundle)
    committed = text(directory, verify_file)
    path = FIX / directory / bundle
    rc = main([str(path), "--server-key", doc["server"], "--json"])
    assert rc == (0 if expect_ok else 1)
    assert json.loads(capsys.readouterr().out) == json.loads(committed)
    report = verify_nachweis(doc, doc["server"])
    assert json.loads(json.dumps({"kind": "nachweis", **report})) == json.loads(committed)


def test_ap2_trucehq_allow_verifies(capsys):
    d = fx("ap2-trucehq-ambiguous-description", "bundle-allow.json")
    assert d["records"][0]["decision"] == "allow"
    assert d["records"][0]["reasons"] == ["OK"]
    assert d["records"][0]["intent"]["reference"]["description"] == "running shoes, size 42, not white, under $120"
    assert d["records"][0]["intent"]["reference"]["item"] == "cream running shoes, size 42"
    assert d["records"][0]["amount"] == "95.00" and d["records"][0]["currency"] == "USD"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK" and r["records"][0]["intentHash"] == "OK"
    _assert_cli_matches("ap2-trucehq-ambiguous-description", "bundle-allow.json", "verify-allow.json", True, capsys)


def test_ap2_trucehq_tampered_description_fails(capsys):
    original = fx("ap2-trucehq-ambiguous-description", "bundle-allow.json")
    d = fx("ap2-trucehq-ambiguous-description", "bundle-tampered-description.json")
    assert d["records"][0]["intent"]["reference"]["description"] == "running shoes, size 42, white or cream, under $120"
    assert d["records"][0]["hash"] == original["records"][0]["hash"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False and r["verdict"] == "not_verified"
    assert r["records"][0]["hash"] == "FAIL"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ap2-trucehq-ambiguous-description",
        "bundle-tampered-description.json",
        "verify-tampered-description.json",
        False,
        capsys,
    )


def test_ap2_393_review_binding_allow_verifies(capsys):
    d = fx("ap2-393-review-binding", "bundle-allow.json")
    summary = (FIX / "ap2-393-review-binding" / "rendered-summary.en-US.txt").read_bytes()
    german = (FIX / "ap2-393-review-binding" / "rendered-summary.de-DE.txt").read_bytes()
    digest = "sha256:" + hashlib.sha256(summary).hexdigest()
    german_digest = "sha256:" + hashlib.sha256(german).hexdigest()
    binding = d["records"][0]["intent"]["review_binding"]
    assert d["records"][0]["decision"] == "allow"
    assert d["records"][0]["reasons"] == ["OK"]
    assert d["records"][0]["amount"] == "24.00" and d["records"][0]["currency"] == "EUR"
    assert d["records"][0]["intent"]["amount"] == "24.00"
    assert d["records"][0]["intent"]["payee"]["value"] == "shop.example"
    assert d["records"][0]["payee"]["value"] == "shop.example"
    assert d["records"][0]["intent"]["reference"]["item"] == "Field notebook"
    assert binding["rendered_summary_digest"] == digest
    assert digest != german_digest
    assert binding["language_tag"] == "en-US"
    assert binding["terms_locale"] == "de-DE"
    assert binding["language_tag"] != binding["terms_locale"]
    assert "30 Tage Rückgaberecht".encode("utf-8") in summary
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK" and r["records"][0]["intentHash"] == "OK"
    report = json.dumps(r)
    assert "interpretation" not in report and "disputed" not in report
    committed = text("ap2-393-review-binding", "verify-allow.json")
    assert "interpretation" not in committed and "disputed" not in committed
    _assert_cli_matches("ap2-393-review-binding", "bundle-allow.json", "verify-allow.json", True, capsys)


def test_ap2_393_tampered_review_binding_fails(capsys):
    original = fx("ap2-393-review-binding", "bundle-allow.json")
    d = fx("ap2-393-review-binding", "bundle-tampered-review-binding.json")
    assert d["records"][0]["intent"]["review_binding"]["terms_locale"] == "en-US"
    assert d["records"][0]["intent"]["review_binding"]["language_tag"] == original["records"][0]["intent"]["review_binding"]["language_tag"]
    assert d["records"][0]["hash"] == original["records"][0]["hash"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False and r["verdict"] == "not_verified"
    assert r["records"][0]["hash"] == "FAIL"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ap2-393-review-binding",
        "bundle-tampered-review-binding.json",
        "verify-tampered-review-binding.json",
        False,
        capsys,
    )


def test_ossf66_signed_refusal_verifies(capsys):
    d = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    assert d["records"][0]["decision"] == "deny"
    assert d["records"][0]["reasons"] == ["CAP_PER_TX_EXCEEDED"]
    assert d["records"][0]["intent"]["amount"] == "150.00"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    _assert_cli_matches("ossf-66-signed-refusal-replay", "refusal-original.json", "verify-original.json", True, capsys)


def test_ossf66_mutated_amount_replay_fails(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    d = fx("ossf-66-signed-refusal-replay", "refusal-mutated-amount.json")
    assert d["records"][0]["intent"]["amount"] == "15.00"
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-mutated-amount.json",
        "verify-mutated-amount.json",
        False,
        capsys,
    )


def test_ossf66_mutated_payee_replay_fails(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    d = fx("ossf-66-signed-refusal-replay", "refusal-mutated-payee.json")
    assert d["records"][0]["intent"]["amount"] == "150.00"
    assert d["records"][0]["amount"] == "150.00"
    assert d["records"][0]["intent"]["currency"] == "USD"
    assert d["records"][0]["currency"] == "USD"
    assert d["records"][0]["intent"]["amount"] == original["records"][0]["intent"]["amount"]
    assert d["records"][0]["amount"] == original["records"][0]["amount"]
    assert d["records"][0]["intent"]["currency"] == original["records"][0]["intent"]["currency"]
    assert d["records"][0]["currency"] == original["records"][0]["currency"]
    assert d["records"][0]["intent"]["payee"]["value"] == "other-shop.example"
    assert d["records"][0]["payee"]["value"] == "other-shop.example"
    assert d["records"][0]["intent"]["payee"]["value"] != original["records"][0]["intent"]["payee"]["value"]
    assert d["records"][0]["payee"]["value"] != original["records"][0]["payee"]["value"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intent"]["agentSignature"] == original["records"][0]["intent"]["agentSignature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    assert d["records"][0]["hash"] != original["records"][0]["hash"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-mutated-payee.json",
        "verify-mutated-payee.json",
        False,
        capsys,
    )


def test_ossf66_amount_format_replay_fails(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    d = fx("ossf-66-signed-refusal-replay", "refusal-mutated-amount-format.json")
    assert d["records"][0]["intent"]["amount"] == "150.0"
    assert d["records"][0]["amount"] == "150.0"
    assert d["records"][0]["intent"]["amount"] != original["records"][0]["intent"]["amount"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intent"]["agentSignature"] == original["records"][0]["intent"]["agentSignature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    assert d["records"][0]["hash"] != original["records"][0]["hash"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["hash"] == "OK"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-mutated-amount-format.json",
        "verify-mutated-amount-format.json",
        False,
        capsys,
    )


def test_ossf66_nfc_payee_refusal_verifies(capsys):
    d = fx("ossf-66-signed-refusal-replay", "refusal-original-nfc-payee.json")
    assert d["records"][0]["decision"] == "deny"
    assert d["records"][0]["intent"]["amount"] == "150.00"
    assert d["records"][0]["intent"]["payee"]["value"] == "shop.example"
    assert d["records"][0]["intent"]["payee"]["name"] == "Caf\u00e9"
    assert d["records"][0]["payee"]["name"] == "Caf\u00e9"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-original-nfc-payee.json",
        "verify-original-nfc-payee.json",
        True,
        capsys,
    )


def test_ossf66_nfd_payee_replay_fails(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original-nfc-payee.json")
    d = fx("ossf-66-signed-refusal-replay", "refusal-mutated-payee-nfd.json")
    assert d["records"][0]["intent"]["amount"] == "150.00"
    assert d["records"][0]["amount"] == "150.00"
    assert d["records"][0]["intent"]["payee"]["value"] == "shop.example"
    assert d["records"][0]["payee"]["value"] == "shop.example"
    assert d["records"][0]["intent"]["payee"]["name"] == "Cafe\u0301"
    assert d["records"][0]["payee"]["name"] == "Cafe\u0301"
    assert d["records"][0]["intent"]["payee"]["name"] != original["records"][0]["intent"]["payee"]["name"]
    assert unicodedata.normalize("NFC", d["records"][0]["intent"]["payee"]["name"]) == original["records"][0]["intent"]["payee"]["name"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intent"]["agentSignature"] == original["records"][0]["intent"]["agentSignature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    assert d["records"][0]["hash"] != original["records"][0]["hash"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["hash"] == "OK"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-mutated-payee-nfd.json",
        "verify-mutated-payee-nfd.json",
        False,
        capsys,
    )


def test_ossf66_duplicate_amount_key_fails_after_last_wins_parse(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    raw = text("ossf-66-signed-refusal-replay", "refusal-duplicate-amount-key.json")
    assert '"amount": "150.00",\n        "amount": "151.00"' in raw
    assert raw.count('"amount": "150.00"') == 2
    assert raw.count('"amount": "151.00"') == 1
    d = json.loads(raw)
    assert d["records"][0]["intent"]["amount"] == "151.00"
    assert d["records"][0]["amount"] == original["records"][0]["amount"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intent"]["agentSignature"] == original["records"][0]["intent"]["agentSignature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    assert d["records"][0]["hash"] != original["records"][0]["hash"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["hash"] == "OK"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-duplicate-amount-key.json",
        "verify-duplicate-amount-key.json",
        False,
        capsys,
    )


def test_ossf61_pair_a_same_instant_with_seq_is_lag(capsys):
    d = fx("ossf-61-revocation-tie", "bundle-revocation-tie-a.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
    assert d["records"][1]["receivedAt"] == d["records"][2]["statusAtSubmission"]["readAt"]
    assert d["records"][1]["revocationSeq"] == 1
    assert r["records"][2]["revocationRead"].startswith("LAG")
    assert r["revocationReadsLagging"] == 1
    _assert_cli_matches("ossf-61-revocation-tie", "bundle-revocation-tie-a.json", "verify-revocation-tie-a.json", True, capsys)


def test_ossf61_pair_b_same_instant_without_seq_is_not_compared(tmp_path, capsys):
    d = fx("ossf-61-revocation-tie", "bundle-revocation-tie-b.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
    assert "revocationSeq" not in d["records"][1]
    assert r["records"][2]["revocationRead"] == "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)"
    assert r["revocationReadsLagging"] == 0
    _assert_cli_matches("ossf-61-revocation-tie", "bundle-revocation-tie-b.json", "verify-revocation-tie-b.json", True, capsys)
    path = tmp_path / "tie-b.json"
    path.write_text(json.dumps(d), encoding="utf-8")
    assert main([str(path), "--server-key", d["server"]]) == 0
    out = capsys.readouterr().out
    assert "revocationRead=NOT_COMPARED" in out
    assert out.strip().splitlines()[-1] == "VERIFIED"


def _assert_any_cli(directory, bundle, verify_file, expect_ok, server_key, capsys):
    committed = text(directory, verify_file)
    path = FIX / directory / bundle
    rc = main([str(path), "--server-key", server_key, "--json"])
    assert rc == (0 if expect_ok else 1)
    assert json.loads(capsys.readouterr().out) == json.loads(committed)
    report = verify_any(fx(directory, bundle), server_key)
    assert json.loads(json.dumps(report)) == json.loads(committed)


def test_acp343_canonical_state_verifies(capsys):
    d = fx("acp-343-approved-state-binding", "canonical-approved-state.json")
    assert d["vector"] == "canonical-state"
    assert set(d["approved_state"]) == {"total", "currency", "line_items", "merchant", "allowance"}
    seller = fx("acp-343-approved-state-binding", "vector-match.json")["server"]
    r = verify_any(d, seller)
    assert r["ok"], json.dumps(r, indent=2)
    assert r["canonical"] == "OK" and r["approvedStateHash"] == "OK"
    _assert_any_cli(
        "acp-343-approved-state-binding",
        "canonical-approved-state.json",
        "verify-canonical-approved-state.json",
        True,
        seller,
        capsys,
    )


def test_acp343_match_verifies(capsys):
    d = fx("acp-343-approved-state-binding", "vector-match.json")
    assert d["approved_state_hash"] == d["live_session_hash"]
    assert d["complete"]["charged"] is True and d["complete"]["recalculated"] is False
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["binding"] == "MATCH"
    _assert_any_cli("acp-343-approved-state-binding", "vector-match.json", "verify-match.json", True, d["server"], capsys)


def test_acp343_tampered_session_signed_refusal(capsys):
    match = fx("acp-343-approved-state-binding", "vector-match.json")
    d = fx("acp-343-approved-state-binding", "vector-tampered-session.json")
    assert d["complete"]["charged"] is False and d["complete"]["recalculated"] is False
    assert d["refusal"]["approved_state_hash"] == d["approved_state_hash"]
    assert d["refusal"]["live_session_hash"] == d["live_session_hash"]
    assert d["approved_state_hash"] != d["live_session_hash"]
    assert d["buyer_signature"] == match["buyer_signature"]
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["binding"] == "MISMATCH" and r["charged"] is False
    _assert_any_cli(
        "acp-343-approved-state-binding",
        "vector-tampered-session.json",
        "verify-tampered-session.json",
        True,
        d["server"],
        capsys,
    )


def test_acp343_claimed_match_fails(capsys):
    d = fx("acp-343-approved-state-binding", "vector-tampered-claimed-match.json")
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["binding"] == "MISMATCH" and r["outcome"] == "FAIL"
    _assert_any_cli(
        "acp-343-approved-state-binding",
        "vector-tampered-claimed-match.json",
        "verify-tampered-claimed-match.json",
        False,
        d["server"],
        capsys,
    )


def test_x402_4116_valid_delivery_and_refusal(capsys):
    d = fx("x402-4116-signed-delivery-receipt", "log-valid.json")
    assert d["receipts"][0]["kind"] == "delivery"
    assert d["receipts"][1]["kind"] == "refusal" and d["receipts"][1]["reason"] == "timeout"
    assert d["receipts"][1]["prev_hash"] == d["receipts"][0]["hash"]
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["chain"] == "OK"
    assert r["receipts"][0]["buyerSignature"] == "OK"
    _assert_any_cli("x402-4116-signed-delivery-receipt", "log-valid.json", "verify-valid.json", True, d["server"], capsys)


def test_x402_4116_tampered_chain_fails(capsys):
    original = fx("x402-4116-signed-delivery-receipt", "log-valid.json")
    d = fx("x402-4116-signed-delivery-receipt", "log-tampered-chain.json")
    assert d["receipts"][1]["prev_hash"] != original["receipts"][1]["prev_hash"]
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["chain"] == "FAIL" and r["receipts"][1]["prevHash"] == "FAIL"
    _assert_any_cli(
        "x402-4116-signed-delivery-receipt",
        "log-tampered-chain.json",
        "verify-tampered-chain.json",
        False,
        d["server"],
        capsys,
    )


def test_x402_4116_tampered_body_fails(capsys):
    original = fx("x402-4116-signed-delivery-receipt", "log-valid.json")
    d = fx("x402-4116-signed-delivery-receipt", "log-tampered-body.json")
    assert d["receipts"][0]["response_body"] != original["receipts"][0]["response_body"]
    assert d["receipts"][0]["seller_signature"] == original["receipts"][0]["seller_signature"]
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["receipts"][0]["responseBodyHash"] == "FAIL"
    _assert_any_cli(
        "x402-4116-signed-delivery-receipt",
        "log-tampered-body.json",
        "verify-tampered-body.json",
        False,
        d["server"],
        capsys,
    )


def _acp340_digest(name):
    return "sha256:" + hashlib.sha256((FIX / "acp-340-evidence-links" / name).read_bytes()).hexdigest()


def test_acp340_allow_receipt_verifies(capsys):
    d = fx("acp-340-evidence-links", "receipt-allow.json")
    digest = _acp340_digest("receipt-allow.json")
    assert d["records"][0]["decision"] == "allow"
    assert d["records"][0]["reasons"] == ["OK"]
    assert d["records"][0]["amount"] == "24.00" and d["records"][0]["currency"] == "USD"
    assert d["records"][0]["intent"]["protocol"] == "acp"
    assert digest != "sha256:" + d["records"][0]["hash"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK" and r["records"][0]["signature"] == "OK"
    _assert_cli_matches("acp-340-evidence-links", "receipt-allow.json", "verify-receipt-allow.json", True, capsys)


def test_acp340_compact_reserialization_keeps_nachweis_hash(capsys):
    pretty = fx("acp-340-evidence-links", "receipt-allow.json")
    compact = fx("acp-340-evidence-links", "receipt-allow-compact.json")
    pretty_octets = text("acp-340-evidence-links", "receipt-allow.json")
    compact_octets = text("acp-340-evidence-links", "receipt-allow-compact.json")
    assert pretty_octets != compact_octets
    assert json.dumps(json.loads(pretty_octets), separators=(",", ":")) == compact_octets
    assert compact["records"][0]["hash"] == pretty["records"][0]["hash"]
    assert compact["records"][0]["signature"] == pretty["records"][0]["signature"]
    assert compact["records"][0]["intent"]["agentSignature"] == pretty["records"][0]["intent"]["agentSignature"]
    assert compact["proof"]["signature"] == pretty["proof"]["signature"]
    assert _acp340_digest("receipt-allow.json") != _acp340_digest("receipt-allow-compact.json")
    r = verify_nachweis(compact, compact["server"])
    assert r["ok"], json.dumps(r, indent=2)
    _assert_cli_matches("acp-340-evidence-links", "receipt-allow-compact.json", "verify-receipt-allow-compact.json", True, capsys)


def test_acp340_deny_receipt_verifies(capsys):
    d = fx("acp-340-evidence-links", "receipt-deny.json")
    assert d["records"][0]["decision"] == "deny"
    assert d["records"][0]["reasons"] == ["CAP_PER_TX_EXCEEDED"]
    assert d["records"][0]["amount"] == "80.00"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    _assert_cli_matches("acp-340-evidence-links", "receipt-deny.json", "verify-receipt-deny.json", True, capsys)


def test_acp340_allow_settled_link_verifies(capsys):
    d = fx("acp-340-evidence-links", "vector-allow-settled.json")
    receipt = fx("acp-340-evidence-links", "receipt-allow.json")
    assert d["vector"] == "allow-settled"
    assert d["checkout_session"]["evidence"]["deal_id"] == d["order_event"]["evidence"]["deal_id"]
    assert d["checkout_session"]["evidence"]["record_digest"] == _acp340_digest("receipt-allow.json")
    assert d["order_event"]["evidence"]["record_digest"] == d["checkout_session"]["evidence"]["record_digest"]
    assert d["checkout_session"]["evidence"]["terms_digest"] == _acp340_digest("terms-sealed.json")
    assert d["record_octets"] == text("acp-340-evidence-links", "receipt-allow.json")
    assert d["checkout_session"]["evidence"]["record_digest"] != "sha256:" + receipt["records"][0]["hash"]
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["recordDigest"] == "OK" and r["nachweis"] == "OK" and r["link"] == "MATCH"
    assert r["settledLine"] == "MATCH" and r["order"] == "PRESENT" and r["decision"] == "allow"
    _assert_any_cli("acp-340-evidence-links", "vector-allow-settled.json", "verify-allow-settled.json", True, d["server"], capsys)


def test_acp340_reserialized_receipt_fails_link(capsys):
    d = fx("acp-340-evidence-links", "vector-reserialized-mismatch.json")
    pretty = fx("acp-340-evidence-links", "receipt-allow.json")
    compact = json.loads(d["record_octets"])
    assert d["record_octets"] == text("acp-340-evidence-links", "receipt-allow-compact.json")
    assert d["checkout_session"]["evidence"]["record_digest"] == _acp340_digest("receipt-allow.json")
    assert d["checkout_session"]["evidence"]["record_digest"] != _acp340_digest("receipt-allow-compact.json")
    assert compact["records"][0]["hash"] == pretty["records"][0]["hash"]
    assert compact["records"][0]["signature"] == pretty["records"][0]["signature"]
    nachweis = verify_nachweis(compact, d["server"])
    assert nachweis["ok"], json.dumps(nachweis, indent=2)
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["recordDigest"] == "FAIL" and r["nachweis"] == "OK" and r["link"] == "MISMATCH"
    _assert_any_cli(
        "acp-340-evidence-links",
        "vector-reserialized-mismatch.json",
        "verify-reserialized-mismatch.json",
        False,
        d["server"],
        capsys,
    )


def test_acp340_refused_complete_keeps_deny_link(capsys):
    d = fx("acp-340-evidence-links", "vector-refused-complete.json")
    receipt = fx("acp-340-evidence-links", "receipt-deny.json")
    assert d["order_event"] is None
    assert d["checkout_session"]["complete"]["charged"] is False
    assert d["checkout_session"]["complete"]["refused"] is True
    assert d["checkout_session"]["evidence"]["record_digest"] == _acp340_digest("receipt-deny.json")
    assert d["record_octets"] == text("acp-340-evidence-links", "receipt-deny.json")
    assert receipt["records"][0]["decision"] == "deny"
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["order"] == "ABSENT" and r["decision"] == "deny" and r["charged"] is False
    assert r["settledLine"] == "NOT_CHECKED" and r["nachweis"] == "OK"
    _assert_any_cli("acp-340-evidence-links", "vector-refused-complete.json", "verify-refused-complete.json", True, d["server"], capsys)


def test_acp340_tampered_record_digest_fails(capsys):
    original = fx("acp-340-evidence-links", "vector-allow-settled.json")
    d = fx("acp-340-evidence-links", "vector-tampered-record-digest.json")
    assert d["record_octets"] == original["record_octets"]
    assert d["checkout_session"]["evidence"]["record_digest"] != original["checkout_session"]["evidence"]["record_digest"]
    assert d["checkout_session"]["evidence"]["record_digest"] == _acp340_digest("receipt-allow-compact.json")
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["recordDigest"] == "FAIL" and r["nachweis"] == "OK" and r["link"] == "MISMATCH"
    _assert_any_cli(
        "acp-340-evidence-links",
        "vector-tampered-record-digest.json",
        "verify-tampered-record-digest.json",
        False,
        d["server"],
        capsys,
    )


def test_acp340_settled_amount_mismatch_fails(capsys):
    d = fx("acp-340-evidence-links", "vector-settled-amount-mismatch.json")
    receipt = fx("acp-340-evidence-links", "receipt-allow-over-amount.json")
    assert d["approved_terms"]["amount"] == "24.00"
    assert receipt["records"][0]["amount"] == "36.00" and receipt["records"][0]["decision"] == "allow"
    assert d["checkout_session"]["evidence"]["record_digest"] == _acp340_digest("receipt-allow-over-amount.json")
    assert d["checkout_session"]["evidence"]["terms_digest"] == _acp340_digest("terms-sealed.json")
    nachweis = verify_nachweis(receipt, receipt["server"])
    assert nachweis["ok"], json.dumps(nachweis, indent=2)
    _assert_cli_matches(
        "acp-340-evidence-links",
        "receipt-allow-over-amount.json",
        "verify-receipt-allow-over-amount.json",
        True,
        capsys,
    )
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["recordDigest"] == "OK" and r["termsDigest"] == "OK"
    assert r["nachweis"] == "OK" and r["link"] == "MATCH" and r["settledLine"] == "MISMATCH"
    _assert_any_cli(
        "acp-340-evidence-links",
        "vector-settled-amount-mismatch.json",
        "verify-settled-amount-mismatch.json",
        False,
        d["server"],
        capsys,
    )


AGENTKIT_DIR = "agentkit-1748-baseguard402-preflight-binding"
DEMO_MANDATE = "01M8C99TD64W7PVCKF0X97TESV"
DEMO_INTENT = "sha256:74d1ba1ccf8d3faa260b402fda1faa83ecc86bc8225bfbc053487d6d1ebf400f"


def test_agentkit1748_allow_bundle_verifies(capsys):
    d = fx(AGENTKIT_DIR, "bundle-allow.json")
    nachweis = d["prokura_nachweis_record"]
    assert d["format"] == "agentkit-1748-baseguard402-preflight-binding/v1"
    assert d["vector"] == "allow"
    assert nachweis["format"] == "nachweis/v1"
    assert nachweis["records"][0]["decision"] == "allow"
    assert nachweis["records"][0]["reasons"] == ["OK"]
    assert nachweis["records"][0]["intent"]["amount"] == "0.01"
    assert nachweis["records"][0]["intent"]["currency"] == "USDC"
    assert nachweis["records"][0]["intent"]["rail"] == "x402"
    assert nachweis["records"][0]["intent"]["payee"]["value"] == "x402.baseguard402.xyz"
    assert nachweis["records"][0]["intent"]["reference"]["resource"] == "https://x402.baseguard402.xyz/api/v1/kyb-check"
    assert nachweis["records"][0]["mandateId"] != DEMO_MANDATE
    assert nachweis["records"][0]["intentHash"] != DEMO_INTENT
    assert d["baseguard402_decision_receipt"]["payload"]["mandate_id"] == nachweis["records"][0]["mandateId"]
    assert d["baseguard402_decision_receipt"]["payload"]["intent_hash"] == nachweis["records"][0]["intentHash"]
    nested = verify_nachweis(nachweis, nachweis["server"])
    assert nested["ok"], json.dumps(nested, indent=2)
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["nachweis"] == "OK" and r["intentHash"] == "MATCH" and r["composedDecision"] == "allow"
    _assert_any_cli(AGENTKIT_DIR, "bundle-allow.json", "verify-allow.json", True, d["server"], capsys)


def test_agentkit1748_four_eyes_uses_nachweis_tokens(capsys):
    d = fx(AGENTKIT_DIR, "bundle-four-eyes-stepup.json")
    nachweis = d["prokura_nachweis_record"]
    assert d["vector"] == "step_up"
    assert nachweis["records"][0]["decision"] == "step_up"
    assert nachweis["records"][0]["reasons"] == ["FOUR_EYES_REQUIRED"]
    assert nachweis["records"][0]["gateState"]["stepUpApproved"] is False
    nested = verify_nachweis(nachweis, nachweis["server"])
    assert nested["ok"], json.dumps(nested, indent=2)
    r = verify_any(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["composedDecision"] == "step_up" and r["nachweisDecision"] == "step_up"
    _assert_any_cli(AGENTKIT_DIR, "bundle-four-eyes-stepup.json", "verify-four-eyes-stepup.json", True, d["server"], capsys)


def test_agentkit1748_tampered_intent_rejected(capsys):
    allow = fx(AGENTKIT_DIR, "bundle-allow.json")
    d = fx(AGENTKIT_DIR, "bundle-tampered-intent.json")
    nachweis = d["prokura_nachweis_record"]
    assert d["vector"] == "tampered-intent"
    assert d["baseguard402_decision_receipt"]["signature"] == allow["baseguard402_decision_receipt"]["signature"]
    assert nachweis["records"][0]["intentHash"] != allow["prokura_nachweis_record"]["records"][0]["intentHash"]
    nested = verify_nachweis(nachweis, nachweis["server"])
    assert nested["ok"], json.dumps(nested, indent=2)
    r = verify_any(d, d["server"])
    assert r["ok"] is False and r["nachweis"] == "OK" and r["intentHash"] == "MISMATCH"
    assert r["errors"] == ["INTENT_HASH_MISMATCH"]
    _assert_any_cli(AGENTKIT_DIR, "bundle-tampered-intent.json", "verify-tampered-intent.json", False, d["server"], capsys)
