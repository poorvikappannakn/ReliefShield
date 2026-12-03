import base64
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from crypto.hybrid import CENTRE_ID, ISSUER_ID, canonical_json, create_package, recover_aes_key, sign_package
from crypto.rsa import pss_sign
from database.db import TransactionStore
from services.attack_simulator import run_attack_suite
from services.receiver import authorize_payment, process_package, verify_for_review


def test_review_is_bound_to_input_and_final_approval_rechecks_it(sample_record, keypairs, tmp_path):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    store = TransactionStore(tmp_path / "review.sqlite3")
    keys = centre[1], issuer[0], store
    def issue(record):
        return json.dumps(create_package(record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID))

    original = issue(sample_record)
    replacement = issue(dict(sample_record, relief_amount=sample_record["relief_amount"] + 1))
    reviewed = verify_for_review(original, *keys)
    assert reviewed["status"] == "verified" and reviewed["record"] == sample_record
    assert not store.processed()
    for different in [replacement, original + " "]:
        with pytest.raises(ValueError, match="Verify this package"):
            authorize_payment(different, reviewed, *keys, approve=True)
    # A stale copy of the displayed record cannot change the authorized amount.
    reviewed["record"]["relief_amount"] += 1
    final = authorize_payment(original, reviewed, *keys, approve=True)
    assert final["status"] == "approved" and final["record"] == sample_record
    assert authorize_payment(original, reviewed, *keys, approve=True)["status"] == "duplicate"
    assert len(store.processed()) == 1
    assert [row["status"] for row in store.history()] == ["duplicate", "approved", "verified"]


@pytest.mark.parametrize("stage", ["RSA-PSS signature", "AES-GCM authentication"])
def test_failed_crypto_cannot_authorize(sample_record, keypairs, tmp_path, stage):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    package = create_package(sample_record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
    if stage == "RSA-PSS signature":
        package = sign_package(package, keypairs["attacker"][1])
    else:
        tag = bytearray(base64.b64decode(package["tag"]))
        tag[0] ^= 1
        package = sign_package(dict(package, tag=base64.b64encode(tag).decode()), issuer[1])
    text = json.dumps(package)
    store = TransactionStore(tmp_path / "failed.sqlite3")
    args = centre[1], issuer[0], store
    result = verify_for_review(text, *args)
    assert result["status"] == "rejected" and result["record"] is None
    assert next(step["stage"] for step in result["stages"] if step["ok"] is False) == stage
    with pytest.raises(ValueError):
        authorize_payment(text, result, *args, approve=True)
    assert not store.processed() and len(store.history()) == 1


def test_quick_demo_preserves_supplied_ledger(sample_record, keypairs, tmp_path):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    package = create_package(sample_record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
    normal = TransactionStore(tmp_path / "normal.sqlite3")
    process_package(package, centre[1], issuer[0], normal, approve=True)
    before = normal.processed(), normal.history()
    results = run_attack_suite(sample_record, package, issuer[1], issuer[0], centre[1],
                               keypairs["wrong"][1], keypairs["attacker"][1], normal)
    assert all(row["rejected"] for row in results)
    assert (normal.processed(), normal.history()) == before


def test_centre_mismatch_at_both_ends(sample_record, keypairs, tmp_path):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    other_record = dict(sample_record, distribution_centre="other-centre")
    with pytest.raises(ValueError, match="distribution centre"):
        create_package(other_record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
    # A legacy or faulty issuer can still sign inconsistent metadata.
    package = create_package(other_record, centre[0], issuer[1], ISSUER_ID, "other-centre")
    package.pop("signature")
    package["recipient_id"] = CENTRE_ID
    package["signature"] = base64.b64encode(pss_sign(canonical_json(package), issuer[1])).decode()
    store = TransactionStore(tmp_path / "normal.sqlite3")
    result = process_package(package, centre[1], issuer[0], store, approve=True)
    assert result["status"] == "rejected" and "distribution centre" in result["message"]
    assert result["record"] is None and not store.processed()


@pytest.mark.parametrize("field,value", [
    ("transaction_id", 123), ("beneficiary_id", False), ("beneficiary_name", " "),
    ("district", []), ("state", ""), ("relief_amount", 3.5), ("relief_amount", float("nan")),
    ("relief_amount", True), ("disaster_type", ""), ("timestamp", "yesterday"),
    ("timestamp", "2026-11-30T12:00:00"), ("distribution_centre", 42),
])
def test_sender_rejects_invalid_record_fields(sample_record, keypairs, field, value):
    with pytest.raises(ValueError):
        create_package(dict(sample_record, **{field: value}), keypairs["recipient"][0],
                       keypairs["issuer"][1], ISSUER_ID, CENTRE_ID)


def test_only_reached_checks_have_results(sample_record, keypairs, tmp_path):
    trusted, signing = keypairs["issuer"]
    centre, private = keypairs["recipient"]
    package = create_package(sample_record, centre, signing, ISSUER_ID, CENTRE_ID)
    store = TransactionStore(tmp_path / "stages.sqlite3")
    for data, key, failure in [
        ("{", private, "Package parsing"), ("{}", private, "Package structure"),
        (dict(package, version=True), private, "Package structure"),
        (dict(package, tag="bad"), private, "Package structure"),
        (dict(package, issuer_id="other"), private, "Trusted issuer"),
        (dict(package, signature=base64.b64encode(bytes(256)).decode()), private, "RSA-PSS signature"),
        (sign_package(dict(package, recipient_id="another-centre"), signing), private, "Recipient identity"),
        (package, keypairs["wrong"][1], "RSA-OAEP key recovery"),
    ]:
        result = process_package(data, key, trusted, store, approve=True)
        assert result["status"] == "rejected" and result["record"] is None
        checks = result["stages"]
        index = next(i for i, row in enumerate(checks) if row["stage"] == failure)
        assert all(row["ok"] is True for row in checks[:index])
        assert checks[index]["ok"] is False
        assert all(row["ok"] is None for row in checks[index + 1:])
    assert not store.processed()


def test_concurrent_approvals_and_operator_rejection(sample_record, keypairs, tmp_path):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    package = create_package(sample_record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
    store = TransactionStore(tmp_path / "concurrent.sqlite3")
    declined = process_package(package, centre[1], issuer[0], store, approve=False)
    assert declined["status"] == "rejected" and not store.processed()
    with ThreadPoolExecutor(max_workers=3) as workers:
        def approve(_):
            return process_package(package, centre[1], issuer[0], store, approve=True)

        results = list(workers.map(approve, range(3)))
    assert sorted(result["status"] for result in results) == ["approved", "duplicate", "duplicate"]
    assert len(store.processed()) == 1 and len(store.history()) == 4
    for entry in store.history():
        assert set(entry) == {"attempt_id", "transaction_id", "attempted_at", "status", "detail"}
        assert sample_record["beneficiary_name"] not in str(entry)


def test_payment_requires_explicit_boolean_at_both_entry_points(sample_record, keypairs, tmp_path):
    issuer, centre = keypairs["issuer"], keypairs["recipient"]
    package = json.dumps(create_package(sample_record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID))
    store = TransactionStore(tmp_path / "decision.sqlite3")
    args = centre[1], issuer[0], store
    review = verify_for_review(package, *args)
    assert review["status"] == "verified"
    for function, inputs in ((process_package, (package, *args)),
                             (authorize_payment, (package, review, *args))):
        with pytest.raises(TypeError, match="approve"):
            function(*inputs)
        for invalid in (None, 0, 1, "False", "approve", [], [True]):
            with pytest.raises(ValueError, match="explicit payment decision"):
                function(*inputs, approve=invalid)
    assert not store.processed()
    assert [row["status"] for row in store.history()] == ["verified"]


def test_memory_stores_survive_operations_and_are_independent():
    first, second = TransactionStore(":memory:"), TransactionStore(":memory:")
    try:
        assert first.approve_once("RS-1", "time")
        assert not first.approve_once("RS-1", "time")
        assert not second.processed() and not second.history()
    finally:
        first.close()
        second.close()


def test_valid_signature_bad_tag_and_secret_free_outputs(sample_record, keypairs, tmp_path):
    from services.attack_simulator import attempt_access, check_ciphertext

    public, private = keypairs["recipient"]
    trusted, signing = keypairs["issuer"]
    package = create_package(sample_record, public, signing, ISSUER_ID, CENTRE_ID)
    raw_tag = bytearray(base64.b64decode(package["tag"]))
    raw_tag[0] ^= 1
    # A trusted test issuer signed an internally inconsistent envelope.
    modified = sign_package(dict(package, tag=base64.b64encode(raw_tag).decode()), signing)
    diagnostic = check_ciphertext(modified, private, trusted, flip=False)
    assert diagnostic["pss"] is True and diagnostic["gcm"] is False
    store = TransactionStore(tmp_path / "ledger.sqlite3")
    failed = process_package(modified, private, trusted, store, approve=True)
    assert next(stage for stage in failed["stages"] if stage["ok"] is False)["stage"] == "AES-GCM authentication"
    assert failed["record"] is None and not store.processed()
    approved = process_package(package, private, trusted, store, approve=True)
    access = attempt_access(package, private, trusted)
    exposed = json.dumps([package, approved, access, diagnostic, store.history(), store.processed()])
    secret = recover_aes_key(package, private)
    sensitive = [secret.hex(), base64.b64encode(secret).decode(),
                 *(str(value) for key in (private, signing) for value in (key.p, key.q, key.d))]
    assert all(value not in exposed for value in sensitive)
