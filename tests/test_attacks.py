import copy

from crypto.hybrid import canonical_json, create_package, verify_package_signature
from crypto.rsa import pss_sign
from database.db import TransactionStore
from services.attack_simulator import run_attack_suite
from services.receiver import process_package


def test_forged_package_rejected_by_trusted_issuer(sample_record, keypairs, tmp_path):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, recipient_private = keypairs["recipient"]
    attacker_public, attacker_private = keypairs["attacker"]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    unsigned = {key: value for key, value in package.items() if key != "signature"}
    forged = copy.deepcopy(package)
    forged["signature"] = __import__("base64").b64encode(pss_sign(canonical_json(unsigned), attacker_private)).decode("ascii")
    assert not verify_package_signature(forged, issuer_public, "relief-org-demo")
    store = TransactionStore(tmp_path / "forged.sqlite3")
    outcome = process_package(forged, recipient_private, issuer_public, store, approve=True)
    assert outcome["status"] == "rejected"
    assert not store.has_processed(sample_record["transaction_id"])


def test_duplicate_transaction_rejected_and_attempt_logged(sample_record, keypairs, tmp_path):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, recipient_private = keypairs["recipient"]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    store = TransactionStore(tmp_path / "history.sqlite3")
    first = process_package(package, recipient_private, issuer_public, store, approve=True)
    second = process_package(package, recipient_private, issuer_public, store, approve=True)
    assert first["status"] == "approved"
    assert second["status"] == "duplicate"
    assert store.has_processed(sample_record["transaction_id"])
    assert [entry["status"] for entry in store.history()] == ["duplicate", "approved"]


def test_all_five_attack_demonstrations_use_real_checks(sample_record, keypairs, tmp_path):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, recipient_private = keypairs["recipient"]
    _, wrong_private = keypairs["wrong"]
    _, attacker_private = keypairs["attacker"]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    results = run_attack_suite(sample_record, package, issuer_private, issuer_public,
                               recipient_private, wrong_private, attacker_private,
                               TransactionStore(tmp_path / "attacks.sqlite3"))
    assert len(results) == 5
    assert all(result["rejected"] for result in results), results

