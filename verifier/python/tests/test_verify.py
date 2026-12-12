import base64
import copy
import json
import pathlib

import pytest

import re

from prokura_verify import (
    GENESIS, canonicalize, ed25519_ok, inclusion_proof, intent_hash, merkle_leaf, merkle_node, merkle_root,
    record_hash, record_leaf, server_key_at, verify_any, verify_inclusion, verify_nachweis, verify_proof, verify_root,
)
from prokura_verify.__main__ import main, verdict_line

FIX = pathlib.Path(__file__).resolve().parents[3] / "fixtures"
# Our evidence server key, as published at GET https://api.prokura.network/v1/public/keys and in every signed daily root.
SERVER = "did:key:z6MksY9Gi8N1cbigCxWyR53eLdiTUUTaxq2A1c6mZe5Lea4L"
REAL = ["nachweis-demo-allow.json", "nachweis-demo-step-up.json", "nachweis-demo-deny.json"]


def fx(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", REAL)
def test_real_demo_nachweis_verifies(name):
    r = verify_nachweis(fx(name), SERVER)
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK"
    assert r["verdict"] == "verified" and r["globalLinksNotCheckable"] == 0
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
        assert rec["mandateLink"].startswith("OK")
        assert not str(rec["link"]).startswith("GAP")


def test_root_verifies():
    assert verify_root(fx("root-2026-11-25.json"), SERVER)["ok"]


def test_tampered_amount():
    d = fx("nachweis-demo-allow.json")
    d["records"][1]["amount"] = "1200.00"
    r = verify_nachweis(d, SERVER)
    assert not r["ok"] and r["records"][1]["hash"] == "FAIL"


def test_rehashed_record_fails_signature():
    d = fx("nachweis-demo-allow.json")
    d["records"][1]["amount"] = "99.00"
    d["records"][1]["hash"] = record_hash(d["records"][1])
    r = verify_nachweis(d, SERVER)
    assert r["records"][1]["hash"] == "OK"
    assert r["records"][1]["signature"] == "FAIL"
    assert not r["ok"]


def test_removed_record_breaks_chain():
    d = fx("nachweis-demo-allow.json")
    del d["records"][2]
    r = verify_nachweis(d, SERVER)
    assert r["records"][2]["link"] == "FAIL" and not r["ok"]


def test_wrong_key():
    r = verify_nachweis(fx("nachweis-demo-allow.json"), fx("synthetic-chain.json")["server"])
    assert not r["ok"] and r["records"][0]["signature"].startswith("FAIL")
    assert r["serverKey"].startswith("FAIL")


def test_tampered_export_and_root():
    d = fx("nachweis-demo-allow.json")
    d["subject"] = "x"
    assert verify_nachweis(d, SERVER)["exportProof"] == "FAIL"
    root = fx("root-2026-11-25.json")
    root["treeSize"] = 1
    assert not verify_root(root, SERVER)["ok"]


# Same sentence both verifiers append. Pinned here so a wording drift fails the suite.
_ABSENT = (
    "export has no top-level proof: subject, credential and the other top-level fields "
    "are not bound by a signature (§3.7)"
)


def _records_intact(report):
    assert report["records"]
    for rec in report["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"


def test_export_without_top_level_proof_is_absent():
    """A deleted or null export proof is ABSENT, and ok is false even when records pass.

    A present proof stays OK or FAIL. Tampering subject or the credential's issuance
    time, which the export proof is what binds, does not change the record checks.
    """
    deleted = fx("nachweis-demo-allow.json")
    del deleted["proof"]
    r = verify_nachweis(deleted, SERVER)
    assert r["exportProof"] == "ABSENT"
    assert r["warnings"] == [_ABSENT]
    assert r["ok"] is False
    _records_intact(r)
    # The credential's own proof is not the export proof, and is not verified here.
    assert deleted["credential"]["proof"]["type"] == "DataIntegrityProof"

    null_proof = fx("nachweis-demo-allow.json")
    null_proof["proof"] = None
    r = verify_nachweis(null_proof, SERVER)
    assert r["exportProof"] == "ABSENT" and r["warnings"] == [_ABSENT] and r["ok"] is False
    _records_intact(r)

    subject = fx("nachweis-demo-allow.json")
    del subject["proof"]
    subject["subject"] = "tampered-subject"
    r = verify_nachweis(subject, SERVER)
    assert r["exportProof"] == "ABSENT" and r["ok"] is False
    _records_intact(r)

    issued = fx("nachweis-demo-allow.json")
    del issued["proof"]
    issued["credential"]["validFrom"] = "1999-01-01T00:00:00.000Z"
    issued["credential"]["issuanceDate"] = "1999-01-01T00:00:00.000Z"
    r = verify_nachweis(issued, SERVER)
    assert r["exportProof"] == "ABSENT" and r["ok"] is False
    _records_intact(r)

    # Record checks still run when the proof is gone.
    edited = fx("nachweis-demo-allow.json")
    del edited["proof"]
    edited["records"][1]["amount"] = "1200.00"
    r = verify_nachweis(edited, SERVER)
    assert r["exportProof"] == "ABSENT" and r["ok"] is False
    assert r["records"][1]["hash"] == "FAIL"

    # A proof that is present is unchanged: valid, invalid, or an empty object.
    ok = verify_nachweis(fx("nachweis-demo-allow.json"), SERVER)
    assert ok["ok"] is True and ok["exportProof"] == "OK" and _ABSENT not in ok["warnings"]
    bad = fx("nachweis-demo-allow.json")
    bad["subject"] = "x"
    failed = verify_nachweis(bad, SERVER)
    assert failed["exportProof"] == "FAIL" and failed["ok"] is False and _ABSENT not in failed["warnings"]
    empty = fx("nachweis-demo-allow.json")
    empty["proof"] = {}
    empty_r = verify_nachweis(empty, SERVER)
    assert empty_r["exportProof"] == "FAIL" and _ABSENT not in empty_r["warnings"]
    # A non-object proof value is not "no proof"; that path is unchanged (no exportProof).
    weird = fx("nachweis-demo-allow.json")
    weird["proof"] = "not-an-object"
    weird_r = verify_nachweis(weird, SERVER)
    assert "exportProof" not in weird_r and _ABSENT not in weird_r["warnings"]

    unpinned = fx("nachweis-demo-allow.json")
    del unpinned["proof"]
    r = verify_nachweis(unpinned)
    assert r["exportProof"] == "ABSENT" and r["ok"] is False
    assert len(r["warnings"]) == 2 and r["warnings"][1] == _ABSENT
    assert "self-asserted" in r["warnings"][0]

    case = json.loads((FIX / "profiles" / "proof-absent.json").read_text(encoding="utf-8"))
    assert "proof" not in case["export"]
    assert case["export"]["credential"]["proof"]["type"] == "DataIntegrityProof"
    got = verify_nachweis(case["export"], case["verify"]["serverKey"])
    assert got["exportProof"] == "ABSENT" and got["ok"] is False
    assert {"ok": got["ok"], "exportProof": got["exportProof"], "warnings": got["warnings"]} == case["verify"]["expect"]


def test_bare_record_list_has_no_export_proof():
    records = fx("nachweis-demo-allow.json")["records"]
    r = verify_nachweis(records, SERVER)
    assert "exportProof" not in r
    assert r["warnings"] == []
    assert r["ok"] is True
    _records_intact(r)


def test_synthetic_chain_v1_and_genesis():
    d = fx("synthetic-chain.json")
    r = verify_nachweis(d, d["server"])
    # This fixture is a record chain: the generator writes no export proof (it also
    # carries a note). The records verify; the export verdict is ABSENT.
    assert r["exportProof"] == "ABSENT" and r["ok"] is False
    assert _ABSENT in r["warnings"]
    assert r["records"][0]["link"] == "OK (genesis)"
    assert r["records"][1]["mandateLink"] == "OK (genesis)"
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"


def test_jcs_vectors_match_typescript():
    for v in fx("jcs-vectors.json"):
        assert canonicalize(v["input"]) == v["canonical"]


def test_merkle_prefixes():
    a = merkle_leaf(b"a")
    assert len(a) == 32 and merkle_node(a, a) != merkle_leaf(a + a)


def test_cli_exit_codes(tmp_path, capsys):
    assert main([str(FIX / "nachweis-demo-allow.json"), "--server-key", SERVER]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == "VERIFIED"
    d = fx("nachweis-demo-allow.json")
    d["records"][0]["reasons"] = ["OK", "FOUR_EYES_REQUIRED"]
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(d))
    assert main([str(bad), "--server-key", SERVER]) == 1
    assert main([str(tmp_path / "missing.json")]) == 2


def test_signatures_are_padded_base64url():
    sigs = [fx("root-2026-11-25.json")["signature"]]
    for name in REAL:
        d = fx(name)
        sigs += [r["signature"] for r in d["records"]] + [d["proof"]["signature"]]
    for s in sigs:
        assert re.fullmatch(r"[A-Za-z0-9_-]{86}==", s), s


def test_merkle_vectors_match_typescript():
    vectors = fx("merkle-vectors.json")["vectors"]
    assert vectors[0]["root"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    for v in vectors:
        leaves = [record_leaf(h) for h in v["recordHashes"]]
        assert merkle_root(leaves).hex() == v["root"], v["treeSize"]
        for m, leaf in enumerate(leaves):
            assert [h.hex() for h in inclusion_proof(m, leaves)] == v["auditPaths"][m]
            path = [bytes.fromhex(h) for h in v["auditPaths"][m]]
            assert verify_inclusion(leaf, m, v["treeSize"], path, bytes.fromhex(v["root"]))
            if v["treeSize"] > 1:
                assert not verify_inclusion(leaf, (m + 1) % v["treeSize"], v["treeSize"], path, bytes.fromhex(v["root"]))


def test_merkle_odd_leaf_is_promoted():
    a, b, c = (merkle_leaf(x) for x in (b"a", b"b", b"c"))
    assert merkle_root([a, b, c]) == merkle_node(merkle_node(a, b), c)
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])


def test_signed_inclusion_proofs():
    p = fx("synthetic-proofs.json")
    chain = fx("synthetic-chain.json")
    r = verify_proof(p["rootProof"], chain["server"], chain["records"][1]["hash"])
    assert r["ok"] and r["record"] == "OK", json.dumps(r, indent=2)
    c = verify_any(p["checkpointProof"], chain["server"], chain["records"][2]["hash"])
    assert c["kind"] == "proof" and c["ok"], json.dumps(c, indent=2)
    assert verify_any(p["checkpointProof"]["checkpoint"], chain["server"])["ok"]


def test_tampered_inclusion_proofs():
    chain = fx("synthetic-chain.json")
    key = chain["server"]
    edits = {
        "leaf index": lambda p: p.update(leafIndex=0),
        "record hash": lambda p: p.update(recordHash=chain["records"][0]["hash"]),
        "audit path": lambda p: p["auditPath"].__setitem__(0, "0" * 64),
        "root value": lambda p: p["root"].update(root="0" * 64),
        "tree size": lambda p: p["root"].update(treeSize=4),
        "bool index": lambda p: p.update(leafIndex=True),
    }
    for name, edit in edits.items():
        p = copy.deepcopy(fx("synthetic-proofs.json")["rootProof"])
        edit(p)
        assert not verify_proof(p, key)["ok"], name
    p = fx("synthetic-proofs.json")["rootProof"]
    assert not verify_proof(p, key, chain["records"][0]["hash"])["ok"]
    assert not verify_proof(p, SERVER)["ok"]


def test_key_rotation():
    d = fx("synthetic-rotation.json")
    ring = [k["id"] for k in d["serverKeys"]]
    r = verify_nachweis(d, ring)
    assert r["ok"] and r["serverKeys"] == "OK", json.dumps(r, indent=2)
    cur = verify_nachweis(d, d["server"])
    assert not cur["ok"]
    assert cur["records"][0]["signature"].startswith("FAIL") and cur["records"][1]["signature"] == "OK"
    t = fx("synthetic-rotation.json")
    t["serverKeys"][0]["validUntil"] = t["serverKeys"][1]["validFrom"] = "2026-02-01T08:00:00.000Z"
    assert not verify_nachweis(t, ring)["ok"]


# §4: a window contains createdAt when validFrom <= createdAt < validUntil.
# The instant at validUntil is outside that window: the next window when one
# starts there, otherwise the fallback server key. validUntil null is the
# active key and has no end (docs/nachweis-format.md §4).
_WINDOW_OLD = "did:key:old"
_WINDOW_NEW = "did:key:new"
_WINDOW_FALLBACK = "did:key:server"
_CLOSED_WINDOWS = [
    {"id": _WINDOW_OLD, "validFrom": "2026-02-01T10:00:00.000Z", "validUntil": "2026-02-01T11:00:00.000Z"},
    {"id": _WINDOW_NEW, "validFrom": "2026-02-01T11:00:00.000Z", "validUntil": "2026-02-01T12:00:00.000Z"},
]
_OPEN_WINDOWS = [
    {"id": _WINDOW_OLD, "validFrom": "2026-02-01T10:00:00.000Z", "validUntil": "2026-02-01T11:00:00.000Z"},
    {"id": _WINDOW_NEW, "validFrom": "2026-02-01T11:00:00.000Z", "validUntil": None},
]


@pytest.mark.parametrize(
    "keys,created_at,expected",
    [
        (_CLOSED_WINDOWS, "2026-02-01T09:59:59.999Z", _WINDOW_FALLBACK),
        (_CLOSED_WINDOWS, "2026-02-01T10:00:00.000Z", _WINDOW_OLD),
        (_CLOSED_WINDOWS, "2026-02-01T10:00:00.001Z", _WINDOW_OLD),
        (_CLOSED_WINDOWS, "2026-02-01T10:59:59.999Z", _WINDOW_OLD),
        (_CLOSED_WINDOWS, "2026-02-01T11:00:00.000Z", _WINDOW_NEW),
        (_CLOSED_WINDOWS, "2026-02-01T11:00:00.001Z", _WINDOW_NEW),
        (_CLOSED_WINDOWS, "2026-02-01T11:59:59.999Z", _WINDOW_NEW),
        (_CLOSED_WINDOWS, "2026-02-01T12:00:00.000Z", _WINDOW_FALLBACK),
        (_CLOSED_WINDOWS, "2026-02-01T12:00:00.001Z", _WINDOW_FALLBACK),
        (_OPEN_WINDOWS, "2026-02-01T10:59:59.999Z", _WINDOW_OLD),
        (_OPEN_WINDOWS, "2026-02-01T11:00:00.000Z", _WINDOW_NEW),
        (_OPEN_WINDOWS, "2026-02-01T11:00:00.001Z", _WINDOW_NEW),
        (_OPEN_WINDOWS, "2026-03-01T00:00:00.000Z", _WINDOW_NEW),
    ],
    ids=[
        "1ms-before-start",
        "at-start",
        "1ms-after-start",
        "1ms-before-end",
        "at-end-belongs-to-next-window",
        "1ms-after-shared-boundary",
        "1ms-before-final-end",
        "at-final-end",
        "1ms-after-final-end",
        "open-1ms-before-start",
        "open-at-start",
        "open-1ms-after-start",
        "open-window-has-no-end",
    ],
)
def test_server_key_at_window_boundaries(keys, created_at, expected):
    assert server_key_at(keys, created_at, _WINDOW_FALLBACK) == expected


def test_cli_proof_and_key_ring(tmp_path):
    p = fx("synthetic-proofs.json")
    chain = fx("synthetic-chain.json")
    f = tmp_path / "proof.json"
    f.write_text(json.dumps(p["rootProof"]))
    assert main([str(f), "--server-key", chain["server"], "--record-hash", chain["records"][1]["hash"]]) == 0
    assert main([str(f), "--server-key", chain["server"], "--record-hash", chain["records"][0]["hash"]]) == 1
    d = fx("synthetic-rotation.json")
    ring = ",".join(k["id"] for k in d["serverKeys"])
    assert main([str(FIX / "synthetic-rotation.json"), "--server-key", ring]) == 0
    assert main([str(FIX / "synthetic-rotation.json"), "--server-key", d["server"]]) == 1


def _b64url_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def test_ed25519_strict_vectors():
    corpus = fx("ed25519-strict-vectors.json")
    assert len(corpus["smallOrderPoints"]) == 8
    for v in corpus["vectors"]:
        pub, sig, msg = bytes.fromhex(v["publicKey"]), bytes.fromhex(v["signature"]), bytes.fromhex(v["message"])
        ok = ed25519_ok(pub, _b64url_pad(sig), msg)
        assert ok is (v["expect"] == "accept"), v["id"]
    identity = bytes.fromhex(next(p["publicKey"] for p in corpus["smallOrderPoints"] if p["id"] == "identity"))
    msg = bytes.fromhex("3cbb6b2c1031230eb49f3f7169812d2cc9ffd9123ec140287739334bb4136e6b")
    zero_s = bytes(32)
    for point in corpus["smallOrderPoints"]:
        pt = bytes.fromhex(point["publicKey"])
        assert ed25519_ok(pt, _b64url_pad(identity + zero_s), msg) is False, point["id"] + " as A"
        assert ed25519_ok(identity, _b64url_pad(pt + zero_s), msg) is False, point["id"] + " as R"


def test_non_canonical_s_on_a_real_record():
    d = fx("nachweis-demo-allow.json")
    rec = d["records"][1]
    raw = base64.urlsafe_b64decode(rec["signature"] + "=" * (-len(rec["signature"]) % 4))
    s = int.from_bytes(raw[32:], "little")
    L = (1 << 252) + 27742317777372353535851937790883648493
    rec["signature"] = base64.urlsafe_b64encode(raw[:32] + (s + L).to_bytes(32, "little")).decode()
    r = verify_nachweis(d, SERVER)
    assert r["records"][1]["hash"] == "OK"
    assert r["records"][1]["signature"] == "FAIL"
    assert not r["ok"]


def test_synthetic_parent_revocation_cascade():
    d = fx("synthetic-parent-revocation.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK"
    assert len(r["records"]) == 3
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
        assert rec["mandateLink"].startswith("OK")
    assert r["records"][0]["link"] == "OK (genesis)"
    assert r["records"][1]["mandateLink"] == "OK (genesis)"

    allow, revocation, deny = d["records"]
    assert allow["kind"] == "pay" and allow["decision"] == "allow" and allow["reasons"] == ["OK"]
    assert allow["gateState"]["revocationBit"] is False
    assert allow["mandateId"] == "C1"
    assert d["credential"]["credentialSubject"]["delegation"]["parent"] == "P1"

    assert revocation["kind"] == "revocation"
    assert revocation["decision"] is None and revocation["reasons"] == []
    assert revocation["intent"] is None and revocation["gateState"] is None
    assert revocation["mandateId"] == d["credential"]["credentialSubject"]["delegation"]["parent"]

    assert deny["kind"] == "pay" and deny["decision"] == "deny" and deny["reasons"] == ["MANDATE_REVOKED"]
    assert deny["gateState"]["revocationBit"] is True
    assert deny["mandateId"] == allow["mandateId"]
    assert deny["agentId"] == allow["agentId"]
    assert deny["amount"] == allow["amount"] and deny["currency"] == allow["currency"]
    assert deny["payee"] == allow["payee"]

    # The child is still inside its validity window at the deny. The public
    # verifier does not check this, or revocation; it is part of the recorded vector.
    assert d["credential"]["validFrom"] <= allow["gateState"]["now"]
    assert deny["gateState"]["now"] < d["credential"]["validUntil"]
    assert d["credential"]["credentialSubject"]["id"] == deny["intent"]["agentId"]
    assert r["records"][0]["agentSignature"] == "OK"
    assert r["records"][0]["agentIsCredentialSubject"] == "OK"
    assert r["records"][2]["agentSignature"] == "OK"
    assert r["records"][2]["agentIsCredentialSubject"] == "OK"
    assert "agentSignature" not in r["records"][1]


def test_tampered_parent_revocation_deny_breaks_hash():
    d = fx("synthetic-parent-revocation.json")
    d["records"][2]["decision"] = "allow"
    d["records"][2]["reasons"] = ["OK"]
    r = verify_nachweis(d, d["server"])
    assert r["records"][2]["hash"] == "FAIL" and not r["ok"]


# Two mandates interleaved on the global chain, then one mandate exported alone.
# A1, B1, A2, B2, A3. Session A is A1, A2, A3. A2 and A3 point at B, which is absent.

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars = []
    while n:
        n, rem = divmod(n, 58)
        chars.append(_B58[rem])
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(chars))


def _throwaway_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    did = "did:key:z" + _b58encode(bytes([0xED, 0x01]) + pub)
    return key, did


def _sig(key, data: bytes) -> str:
    return base64.urlsafe_b64encode(key.sign(data)).decode("ascii")


def _interleaved_records(key):
    """Global chain A1, B1, A2, B2, A3. Two sessions, each a v2 mandate chain."""
    intent = {
        "amount": "1.00", "currency": "EUR",
        "payee": {"type": "domain", "value": "example.org"},
        "purpose": "software", "rail": "mollie",
    }
    ih = intent_hash(intent)
    plan = [("A", 1, "A1"), ("B", 1, "B1"), ("A", 2, "A2"), ("B", 2, "B2"), ("A", 3, "A3")]
    records = []
    prev = GENESIS
    mprev = {"A": GENESIS, "B": GENESIS}
    for i, (mandate, seq, rid) in enumerate(plan):
        r = {
            "id": rid, "kind": "pay", "refId": None, "mandateId": mandate, "agentId": None,
            "principalId": "did:web:example.org", "intent": intent, "intentHash": ih,
            "decision": "allow", "reasons": ["OK"], "stepUp": None,
            "gateState": {"now": f"2026-12-09T10:00:0{i}.000Z"},
            "rail": "mollie", "railRef": None, "railStatus": None,
            "amount": "1.00", "currency": "EUR", "payee": intent["payee"],
            "createdAt": f"2026-12-09T10:00:0{i}.500Z",
            "prevHash": prev, "v": 2, "mandateSeq": seq, "mandatePrevHash": mprev[mandate],
            "agentName": "synthetic",
        }
        r["hash"] = record_hash(r)
        r["signature"] = _sig(key, bytes.fromhex(r["hash"]))
        prev = r["hash"]
        mprev[mandate] = r["hash"]
        records.append(r)
    return records


def _signed_export(records, key, did):
    doc = {
        "format": "nachweis/v1",
        "exportedAt": "2026-12-09T10:05:00.000Z",
        "subject": "session",
        "records": records,
        "server": did,
    }
    doc["proof"] = {
        "type": "Ed25519Canonical",
        "verificationMethod": did,
        "signature": _sig(key, canonicalize(doc).encode("utf-8")),
    }
    return doc


def _session_a_export():
    key, did = _throwaway_key()
    records = _interleaved_records(key)
    exported = [r for r in records if r["mandateId"] == "A"]
    return _signed_export(exported, key, did), key, did


def _resign(doc, key, index):
    rec = doc["records"][index]
    rec["hash"] = record_hash(rec)
    rec["signature"] = _sig(key, bytes.fromhex(rec["hash"]))
    body = {k: v for k, v in doc.items() if k != "proof"}
    doc["proof"]["signature"] = _sig(key, canonicalize(body).encode("utf-8"))


def test_interleaved_session_export_is_qualified_verified(tmp_path, capsys):
    doc, _key, did = _session_a_export()
    r = verify_nachweis(doc, did)
    assert r["ok"] is True
    assert r["exportProof"] == "OK"
    assert r["verdict"] == "verified_session"
    assert r["globalLinksNotCheckable"] == 2
    assert r["records"][0]["link"] == "OK (genesis)"
    assert r["records"][1]["link"].startswith("GAP")
    assert r["records"][2]["link"].startswith("GAP")
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
        assert rec["mandateLink"].startswith("OK")
        assert rec["intentHash"] == "OK"
    path = tmp_path / "session-a.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert main([str(path), "--server-key", did]) == 0
    text = capsys.readouterr().out
    assert text.strip().splitlines()[-1] == "VERIFIED (session chain; 2 global links not checkable in this export)"
    assert "link=GAP" in text
    assert main([str(path), "--server-key", did, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "verified_session"
    assert report["globalLinksNotCheckable"] == 2
    assert report["ok"] is True
    assert verdict_line(report) == "VERIFIED (session chain; 2 global links not checkable in this export)"
    assert verdict_line({"ok": True, "verdict": "verified_session", "globalLinksNotCheckable": 1}) == (
        "VERIFIED (session chain; 1 global link not checkable in this export)"
    )


def test_tampered_record_in_gapped_export_fails():
    doc, _key, did = _session_a_export()
    doc["records"][1]["amount"] = "9.99"
    r = verify_nachweis(doc, did)
    assert r["ok"] is False
    assert r["verdict"] == "not_verified"
    assert r["records"][1]["hash"] == "FAIL"


def test_broken_mandate_link_in_gapped_export_fails():
    doc, key, did = _session_a_export()
    doc["records"][2]["mandatePrevHash"] = "f" * 64
    _resign(doc, key, 2)
    r = verify_nachweis(doc, did)
    assert r["records"][2]["hash"] == "OK" and r["records"][2]["signature"] == "OK"
    assert r["records"][2]["mandateLink"] == "FAIL"
    assert r["records"][2]["link"] == "FAIL"
    assert r["exportProof"] == "OK"
    assert r["ok"] is False and r["verdict"] == "not_verified"


def test_prevhash_in_export_but_not_predecessor_fails():
    doc, key, did = _session_a_export()
    # A3's prevHash names A1, which is in the file, but A2 is the preceding record.
    doc["records"][2]["prevHash"] = doc["records"][0]["hash"]
    _resign(doc, key, 2)
    r = verify_nachweis(doc, did)
    assert r["records"][2]["hash"] == "OK" and r["records"][2]["signature"] == "OK"
    assert r["records"][2]["mandateLink"].startswith("OK")
    assert r["records"][2]["link"] == "FAIL"
    assert r["ok"] is False and r["verdict"] == "not_verified"


def test_contiguous_interleaved_chain_stays_verified(tmp_path, capsys):
    key, did = _throwaway_key()
    doc = _signed_export(_interleaved_records(key), key, did)
    r = verify_nachweis(doc, did)
    assert r["ok"] is True
    assert r["verdict"] == "verified"
    assert r["globalLinksNotCheckable"] == 0
    assert r["records"][0]["link"] == "OK (genesis)"
    for rec in r["records"][1:]:
        assert rec["link"] == "OK"
        assert rec["mandateLink"].startswith("OK")
    path = tmp_path / "full.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert main([str(path), "--server-key", did]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == "VERIFIED"


# §2.4 / §3.8. Receipt time on a revocation, and the revocation sequence read at
# submission on an execution. Old records omit the keys. LAG is the recorded
# ordering when a revocation was received before that read and is not in it.

_LAG = (
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02.000Z "
    "is before readAt 2026-04-01T10:00:04.000Z and above revocationSeq 0)"
)
_EQUAL_LAG = (
    "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02.000Z "
    "equals readAt 2026-04-01T10:00:02.000Z and is above revocationSeq 0)"
)
_NOT_COMPARED = "NOT_COMPARED (revocation M1-REVOKE omits receivedAt and revocationSeq)"


def test_pre_receipt_exports_have_no_revocation_read_check():
    names = REAL + ["synthetic-chain.json", "synthetic-parent-revocation.json", "synthetic-rotation.json"]
    for name in names:
        d = fx(name)
        r = verify_nachweis(d, d.get("server") or SERVER)
        assert r["revocationReadsLagging"] == 0, name
        for rec in r["records"]:
            assert "revocation" not in rec and "revocationRead" not in rec, (name, rec.get("id"))


def _gap_records():
    payee = {"type": "domain", "value": "example.org"}
    allow = {
        "id": "M1-ALLOW", "kind": "pay", "refId": None, "mandateId": "M1", "agentId": None,
        "principalId": "did:web:example.org", "intent": None, "intentHash": None,
        "decision": "allow", "reasons": ["OK"], "stepUp": None,
        "gateState": {"now": "2026-04-01T10:00:00.000Z", "revocationBit": False},
        "rail": "mollie", "railRef": None, "railStatus": None,
        "amount": "9.00", "currency": "EUR", "payee": payee,
        "createdAt": "2026-04-01T10:00:00.500Z", "v": 2, "agentName": "synthetic",
    }
    revocation = {
        "id": "M1-REVOKE", "kind": "revocation", "refId": None, "mandateId": "M1", "agentId": None,
        "principalId": "did:web:example.org", "intent": None, "intentHash": None,
        "decision": None, "reasons": [], "stepUp": None, "gateState": None,
        "rail": None, "railRef": None, "railStatus": None,
        "amount": None, "currency": None, "payee": None,
        "createdAt": "2026-04-01T10:00:02.500Z", "v": 2, "agentName": None,
        "requestedBy": "did:web:example.org",
        "receivedAt": "2026-04-01T10:00:02.000Z",
        "receivedAtClock": "operator",
        "revocationSeq": 1,
    }
    execution = {
        "id": "M1-EXEC", "kind": "execution", "refId": "M1-ALLOW", "mandateId": "M1", "agentId": None,
        "principalId": "did:web:example.org", "intent": None, "intentHash": None,
        "decision": None, "reasons": [], "stepUp": None, "gateState": None,
        "rail": "mollie", "railRef": "tr_gap_1", "railStatus": None,
        "amount": "9.00", "currency": "EUR", "payee": payee,
        "createdAt": "2026-04-01T10:00:05.500Z", "v": 2, "agentName": "synthetic",
        "statusAtSubmission": {"readAt": "2026-04-01T10:00:04.000Z", "revocationSeq": 0},
    }
    return [allow, revocation, execution]


def _chain_export(records, key, did):
    prev = None
    last = {}
    for i, rec in enumerate(records):
        rec["prevHash"] = GENESIS if i == 0 else prev
        if rec.get("v") == 2 and isinstance(rec.get("mandateId"), str):
            prior = last.get(rec["mandateId"])
            if prior is None:
                rec["mandateSeq"] = 1
                rec["mandatePrevHash"] = GENESIS
            else:
                rec["mandateSeq"] = prior["mandateSeq"] + 1
                rec["mandatePrevHash"] = prior["hash"]
        rec["hash"] = record_hash(rec)
        rec["signature"] = _sig(key, bytes.fromhex(rec["hash"]))
        prev = rec["hash"]
        if rec.get("v") == 2 and isinstance(rec.get("mandateId"), str):
            last[rec["mandateId"]] = rec
    return _signed_export(records, key, did)


def _verify_gap(tweaks=None):
    key, did = _throwaway_key()
    records = _gap_records()
    if tweaks:
        tweaks(records)
    return verify_nachweis(_chain_export(records, key, did), did)


def _kinds(report, kind):
    return [rec for rec in report["records"] if rec["kind"] == kind]


def test_revocation_between_allow_and_execution_is_lag(tmp_path, capsys):
    d = fx("synthetic-revocation-gap.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is True, json.dumps(r, indent=2)
    assert r["exportProof"] == "OK"
    assert r["verdict"] == "verified"
    assert r["revocationReadsLagging"] == 1
    assert "revocation" not in r["records"][0] and "revocationRead" not in r["records"][0]
    assert r["records"][1]["revocation"] == "OK"
    assert r["records"][2]["revocationRead"] == _LAG
    assert r["records"][0]["agentSignature"] == "OK"
    assert r["records"][2]["agentSignature"] == "OK"
    assert "agentSignature" not in r["records"][1]
    allow, revocation, execution = d["records"]
    for key in ("requestedBy", "receivedAt", "receivedAtClock", "revocationSeq", "statusAtSubmission"):
        assert key not in allow
    assert allow["decision"] == "allow" and allow["kind"] == "pay"
    assert revocation["kind"] == "revocation"
    assert revocation["requestedBy"] == "did:web:example.org"
    assert revocation["receivedAtClock"] == "operator"
    assert revocation["revocationSeq"] == 1
    assert revocation["receivedAt"] < revocation["createdAt"]
    assert execution["kind"] == "execution" and execution["refId"] == allow["id"]
    assert execution["statusAtSubmission"] == {"readAt": "2026-04-01T10:00:04.000Z", "revocationSeq": 0}
    assert allow["mandateId"] == revocation["mandateId"] == execution["mandateId"]
    assert allow["createdAt"] < revocation["receivedAt"] < execution["statusAtSubmission"]["readAt"] < execution["createdAt"]
    assert verdict_line(r) == "VERIFIED (1 revocation read lags a revocation received earlier)"
    path = tmp_path / "gap.json"
    path.write_text(json.dumps(d), encoding="utf-8")
    assert main([str(path), "--server-key", d["server"]]) == 0
    text = capsys.readouterr().out
    assert "revocationRead=LAG" in text
    assert "revocation=OK" in text
    assert text.strip().splitlines()[-1] == "VERIFIED (1 revocation read lags a revocation received earlier)"
    assert main([str(path), "--server-key", d["server"], "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True and report["revocationReadsLagging"] == 1
    assert report["records"][2]["revocationRead"] == _LAG


def test_equal_instants_are_lag_by_seq_and_missing_timing_is_not_compared(tmp_path, capsys):
    equal = fx("synthetic-revocation-equal-seq.json")
    eq = verify_nachweis(equal, equal["server"])
    assert eq["ok"] is True, json.dumps(eq, indent=2)
    assert eq["verdict"] == "verified" and eq["revocationReadsLagging"] == 1
    assert eq["records"][1]["revocation"] == "OK"
    assert eq["records"][2]["revocationRead"] == _EQUAL_LAG
    assert equal["records"][1]["receivedAt"] == equal["records"][2]["statusAtSubmission"]["readAt"]
    assert equal["records"][1]["receivedAt"] <= equal["records"][1]["createdAt"]
    assert verdict_line(eq) == "VERIFIED (1 revocation read lags a revocation received earlier)"
    equal_path = tmp_path / "equal.json"
    equal_path.write_text(json.dumps(equal), encoding="utf-8")
    assert main([str(equal_path), "--server-key", equal["server"]]) == 0
    equal_text = capsys.readouterr().out
    assert "revocationRead=LAG" in equal_text
    assert equal_text.strip().splitlines()[-1] == "VERIFIED (1 revocation read lags a revocation received earlier)"

    missing = fx("synthetic-revocation-not-compared.json")
    nc = verify_nachweis(missing, missing["server"])
    assert nc["ok"] is True, json.dumps(nc, indent=2)
    assert nc["verdict"] == "verified" and nc["revocationReadsLagging"] == 0
    assert nc["records"][1]["revocation"] == "OK"
    assert missing["records"][1]["requestedBy"] == "did:web:example.org"
    assert "receivedAt" not in missing["records"][1] and "revocationSeq" not in missing["records"][1]
    assert nc["records"][2]["revocationRead"] == _NOT_COMPARED
    assert verdict_line(nc) == "VERIFIED"
    missing_path = tmp_path / "not-compared.json"
    missing_path.write_text(json.dumps(missing), encoding="utf-8")
    assert main([str(missing_path), "--server-key", missing["server"]]) == 0
    missing_text = capsys.readouterr().out
    assert "revocationRead=NOT_COMPARED" in missing_text
    assert missing_text.strip().splitlines()[-1] == "VERIFIED"
    assert main([str(missing_path), "--server-key", missing["server"], "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["records"][2]["revocationRead"] == _NOT_COMPARED
    assert report["revocationReadsLagging"] == 0


def test_revocation_read_lag_follows_recorded_instants():
    reflected = _verify_gap(lambda rs: rs[2]["statusAtSubmission"].__setitem__("revocationSeq", 1))
    assert reflected["ok"] and reflected["records"][2]["revocationRead"] == "OK"
    assert reflected["revocationReadsLagging"] == 0 and reflected["verdict"] == "verified"
    assert verdict_line(reflected) == "VERIFIED"

    after = _verify_gap(lambda rs: rs[2]["statusAtSubmission"].__setitem__("readAt", "2026-04-01T10:00:01.000Z"))
    assert after["ok"] and after["records"][2]["revocationRead"] == "OK"

    same = _verify_gap(lambda rs: rs[2]["statusAtSubmission"].__setitem__("readAt", "2026-04-01T10:00:02.000Z"))
    assert same["ok"] and same["records"][2]["revocationRead"] == _EQUAL_LAG
    assert same["revocationReadsLagging"] == 1

    def offset_equal(rs):
        rs[1]["receivedAt"] = "2026-04-01T10:00:04.000+00:00"
        rs[1]["createdAt"] = "2026-04-01T10:00:04.500Z"
        rs[2]["statusAtSubmission"]["readAt"] = "2026-04-01T10:00:04.000Z"
    equal_offset = _verify_gap(offset_equal)
    assert equal_offset["ok"] and equal_offset["records"][2]["revocationRead"] == (
        "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:04.000+00:00 "
        "equals readAt 2026-04-01T10:00:04.000Z and is above revocationSeq 0)"
    )

    # 09:00 at UTC-2 is 11:00Z, after the 10:00Z read. String order would say otherwise.
    def looks_earlier(rs):
        rs[1]["receivedAt"] = "2026-04-01T09:00:00.000-02:00"
        rs[1]["createdAt"] = "2026-04-01T11:00:01.000Z"
    later_in_utc = _verify_gap(looks_earlier)
    assert later_in_utc["ok"] and later_in_utc["records"][2]["revocationRead"] == "OK"

    # 12:00 at UTC+2 is 10:00:02Z, before the 10:00:04Z read.
    actually_earlier = _verify_gap(lambda rs: rs[1].__setitem__("receivedAt", "2026-04-01T12:00:02.000+02:00"))
    assert actually_earlier["ok"] and actually_earlier["records"][2]["revocationRead"].startswith("LAG")

    def leap(rs):
        rs[1]["receivedAt"] = "2024-02-29T00:00:00.000Z"
        rs[1]["createdAt"] = "2024-03-01T00:00:00.000Z"
        rs[2]["statusAtSubmission"]["readAt"] = "2024-03-01T00:00:00.000Z"
    assert _verify_gap(leap)["records"][2]["revocationRead"].startswith("LAG")

    def after_leap(rs):
        rs[1]["receivedAt"] = "2024-03-01T00:00:00.000Z"
        rs[1]["createdAt"] = "2024-03-01T00:00:01.000Z"
        rs[2]["statusAtSubmission"]["readAt"] = "2024-02-29T00:00:00.000Z"
    assert _verify_gap(after_leap)["records"][2]["revocationRead"] == "OK"

    other = _verify_gap(lambda rs: rs[2].__setitem__("mandateId", "M2"))
    assert other["ok"] and other["records"][2]["revocationRead"] == "OK"

    default_clock = _verify_gap(lambda rs: rs[1].pop("receivedAtClock"))
    assert default_clock["ok"] and default_clock["records"][1]["revocation"] == "OK"
    assert default_clock["records"][2]["revocationRead"] == _LAG

    def only_requester(rs):
        for key in ("receivedAt", "receivedAtClock", "revocationSeq"):
            del rs[1][key]
    partial = _verify_gap(only_requester)
    assert partial["ok"] and partial["records"][1]["revocation"] == "OK"
    assert partial["records"][2]["revocationRead"] == _NOT_COMPARED
    assert partial["revocationReadsLagging"] == 0 and verdict_line(partial) == "VERIFIED"

    def omit(rs):
        for key in ("requestedBy", "receivedAt", "receivedAtClock", "revocationSeq"):
            del rs[1][key]
        del rs[2]["statusAtSubmission"]
    omitted = _verify_gap(omit)
    assert omitted["ok"] and omitted["verdict"] == "verified" and omitted["revocationReadsLagging"] == 0
    assert "revocation" not in omitted["records"][1] and "revocationRead" not in omitted["records"][2]
    assert verdict_line(omitted) == "VERIFIED"

    def two(rs):
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-AAA"
        extra["revocationSeq"] = 2
        extra["receivedAt"] = "2026-04-01T10:00:01.500Z"
        rs.insert(2, extra)
    named = _verify_gap(two)
    assert named["ok"] and named["revocationReadsLagging"] == 1
    assert _kinds(named, "execution")[0]["revocationRead"] == _LAG

    def two_exec(rs):
        extra = copy.deepcopy(rs[2])
        extra["id"] = "M1-EXEC-2"
        rs.append(extra)
    both = _verify_gap(two_exec)
    assert both["ok"] and both["revocationReadsLagging"] == 2
    assert all(rec["revocationRead"] == _LAG for rec in _kinds(both, "execution"))
    assert verdict_line(both) == "VERIFIED (2 revocation reads lag a revocation received earlier)"


def test_equal_timestamps_use_revocation_seq_and_omitted_timing_is_not_compared():
    def included(rs):
        rs[2]["statusAtSubmission"]["readAt"] = "2026-04-01T10:00:02.000Z"
        rs[2]["statusAtSubmission"]["revocationSeq"] = 1
    got = _verify_gap(included)
    assert got["ok"] and got["records"][2]["revocationRead"] == "OK" and got["revocationReadsLagging"] == 0

    def ahead(rs):
        rs[2]["statusAtSubmission"]["readAt"] = "2026-04-01T10:00:02.000Z"
        rs[2]["statusAtSubmission"]["revocationSeq"] = 2
    assert _verify_gap(ahead)["records"][2]["revocationRead"] == "OK"

    def second(rs):
        rs[1]["receivedAt"] = "2026-04-01T10:00:02Z"
        rs[1]["createdAt"] = "2026-04-01T10:00:03Z"
        rs[2]["statusAtSubmission"]["readAt"] = "2026-04-01T10:00:02Z"
    assert _verify_gap(second)["records"][2]["revocationRead"] == (
        "LAG (revocation M1-REVOKE seq 1 receivedAt 2026-04-01T10:00:02Z "
        "equals readAt 2026-04-01T10:00:02Z and is above revocationSeq 0)"
    )

    def tie(rs):
        rs[2]["statusAtSubmission"]["readAt"] = "2026-04-01T10:00:02.000Z"
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-AAA"
        extra["revocationSeq"] = 2
        extra["receivedAt"] = "2026-04-01T10:00:01.000Z"
        extra["createdAt"] = "2026-04-01T10:00:01.500Z"
        rs.insert(2, extra)
    assert _kinds(_verify_gap(tie), "execution")[0]["revocationRead"] == _EQUAL_LAG

    no_time = _verify_gap(lambda rs: rs[1].pop("receivedAt"))
    assert no_time["ok"] and no_time["records"][1]["revocation"] == "OK"
    assert no_time["records"][2]["revocationRead"] == "NOT_COMPARED (revocation M1-REVOKE omits receivedAt)"
    assert no_time["revocationReadsLagging"] == 0 and verdict_line(no_time) == "VERIFIED"

    no_seq = _verify_gap(lambda rs: rs[1].pop("revocationSeq"))
    assert no_seq["records"][1]["revocation"] == "OK"
    assert no_seq["records"][2]["revocationRead"] == "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)"

    def bare(rs):
        for key in ("requestedBy", "receivedAt", "receivedAtClock", "revocationSeq"):
            del rs[1][key]
    bare_report = _verify_gap(bare)
    assert bare_report["ok"] and "revocation" not in bare_report["records"][1]
    assert bare_report["records"][2]["revocationRead"] == _NOT_COMPARED
    assert verdict_line(bare_report) == "VERIFIED"

    def unnamed(rs):
        rs[1]["id"] = None
        del rs[1]["receivedAt"]
        del rs[1]["revocationSeq"]
    assert _verify_gap(unnamed)["records"][2]["revocationRead"] == (
        "NOT_COMPARED (revocation ? omits receivedAt and revocationSeq)"
    )

    def pick(rs):
        del rs[1]["receivedAt"]
        del rs[1]["receivedAtClock"]
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-AAA"
        extra["receivedAt"] = "2026-04-01T10:00:02.000Z"
        extra["receivedAtClock"] = "operator"
        del extra["revocationSeq"]
        rs.insert(1, extra)
    assert _kinds(_verify_gap(pick), "execution")[0]["revocationRead"] == (
        "NOT_COMPARED (revocation M1-AAA omits revocationSeq)"
    )

    def lag_and_bare(rs):
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-BARE"
        for key in ("receivedAt", "receivedAtClock", "revocationSeq"):
            del extra[key]
        rs.insert(2, extra)
    lag_report = _verify_gap(lag_and_bare)
    assert _kinds(lag_report, "execution")[0]["revocationRead"] == _LAG
    assert lag_report["revocationReadsLagging"] == 1

    def reflected_and_bare(rs):
        rs[2]["statusAtSubmission"]["revocationSeq"] = 1
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-BARE"
        for key in ("receivedAt", "receivedAtClock", "revocationSeq"):
            del extra[key]
        rs.insert(2, extra)
    reflected = _verify_gap(reflected_and_bare)
    assert _kinds(reflected, "execution")[0]["revocationRead"] == (
        "NOT_COMPARED (revocation M1-BARE omits receivedAt and revocationSeq)"
    )
    assert reflected["revocationReadsLagging"] == 0 and verdict_line(reflected) == "VERIFIED"

    none = _verify_gap(lambda rs: rs.pop(1))
    assert none["ok"] and _kinds(none, "execution")[0]["revocationRead"] == "OK"
    assert none["revocationReadsLagging"] == 0 and verdict_line(none) == "VERIFIED"

    def parent(rs):
        rs[1]["mandateId"] = "PARENT"
        del rs[1]["receivedAt"]
        del rs[1]["revocationSeq"]
    parent_report = _verify_gap(parent)
    assert parent_report["ok"] and parent_report["records"][2]["revocationRead"] == "OK"

    written = _verify_gap(lambda rs: rs[1].__setitem__("receivedAt", rs[1]["createdAt"]))
    assert written["records"][1]["revocation"] == "OK"
    assert written["records"][2]["revocationRead"].startswith("LAG ")

    def written_before_read(rs):
        rs[2]["createdAt"] = "2026-04-01T10:00:03.000Z"
        rs[2]["statusAtSubmission"]["revocationSeq"] = 1
    early = _verify_gap(written_before_read)
    assert early["ok"] and early["records"][2]["revocationRead"] == "OK"
    assert early["records"][1]["revocation"] == "OK"


def test_revocation_receipt_fields_must_be_well_formed():
    def assert_fail(tweaks, text, on="revocation"):
        r = _verify_gap(tweaks)
        assert r["ok"] is False and r["verdict"] == "not_verified"
        assert verdict_line(r) == "NOT VERIFIED"
        for rec in _kinds(r, "revocation" if on == "revocation" else "execution"):
            assert rec["hash"] == "OK" and rec["signature"] == "OK"
            assert rec[on if on == "revocation" else "revocationRead"] == text
        if on == "revocation":
            assert _kinds(r, "execution")[0]["revocationRead"] == "OK"

    assert_fail(lambda rs: rs[1].__setitem__("receivedAtClock", "requester"), 'FAIL (receivedAtClock must be "operator")')
    assert_fail(lambda rs: rs[1].__setitem__("receivedAt", "2026-04-01T10:00:03.000Z"), "FAIL (receivedAt is after createdAt)")
    assert_fail(lambda rs: rs[1].__setitem__("receivedAt", "2026-13-01T00:00:00.000Z"), "FAIL (receivedAt is not an ISO 8601 time with an offset)")
    assert_fail(lambda rs: rs[1].__setitem__("receivedAt", "2023-02-29T00:00:00.000Z"), "FAIL (receivedAt is not an ISO 8601 time with an offset)")
    assert_fail(lambda rs: rs[1].__setitem__("revocationSeq", True), "FAIL (revocationSeq must be an integer >= 1)")
    assert_fail(lambda rs: rs[1].__setitem__("requestedBy", ""), "FAIL (requestedBy must be a non-empty string)")
    assert_fail(lambda rs: rs[1].__setitem__("requestedBy", "did:web:example.org\n"), "FAIL (requestedBy must be a non-empty string)")
    assert_fail(
        lambda rs: rs[2]["statusAtSubmission"].pop("readAt"),
        "FAIL (statusAtSubmission needs readAt and revocationSeq)",
        on="execution",
    )
    assert_fail(lambda rs: rs[2].__setitem__("statusAtSubmission", []), "FAIL (statusAtSubmission must be an object)", on="execution")

    def duplicate(rs):
        extra = copy.deepcopy(rs[1])
        extra["id"] = "M1-REVOKE-2"
        rs.insert(2, extra)
    dup = _verify_gap(duplicate)
    assert dup["ok"] is False
    assert all(rec["revocation"] == "FAIL (duplicate revocationSeq for this mandate)" for rec in _kinds(dup, "revocation"))
    assert _kinds(dup, "execution")[0]["revocationRead"] == "OK"


def test_status_at_submission_is_covered_by_the_hash():
    d = fx("synthetic-revocation-gap.json")
    del d["records"][2]["statusAtSubmission"]
    r = verify_nachweis(d, d["server"])
    assert r["records"][2]["hash"] == "FAIL" and r["records"][2]["signature"] == "OK"
    assert "revocationRead" not in r["records"][2] and not r["ok"]

    d = fx("synthetic-revocation-gap.json")
    del d["records"][1]["receivedAt"]
    r = verify_nachweis(d, d["server"])
    assert r["records"][1]["hash"] == "FAIL" and not r["ok"]
    assert r["records"][2]["revocationRead"] == "NOT_COMPARED (revocation M1-REVOKE omits receivedAt)"


def test_verdict_line_qualifies_revocation_read_lag():
    assert verdict_line({"ok": True, "verdict": "verified", "revocationReadsLagging": 1}) == (
        "VERIFIED (1 revocation read lags a revocation received earlier)"
    )
    assert verdict_line({"ok": True, "verdict": "verified_session", "globalLinksNotCheckable": 2, "revocationReadsLagging": 1}) == (
        "VERIFIED (session chain; 2 global links not checkable in this export; 1 revocation read lags a revocation received earlier)"
    )
    assert verdict_line({"ok": False, "verdict": "not_verified", "revocationReadsLagging": 1}) == "NOT VERIFIED"
