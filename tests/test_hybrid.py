import copy

import pytest

from crypto.hybrid import create_package, decrypt_package, package_digest, verify_package_signature


def test_hybrid_round_trip_and_no_secret_material_exported(sample_record, keypairs):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, recipient_private = keypairs["recipient"]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    assert verify_package_signature(package, issuer_public, "relief-org-demo")
    assert decrypt_package(package, recipient_private, issuer_public, "relief-org-demo", "centre-demo") == sample_record
    assert "plaintext_aes_key" not in package and "private_key" not in package
    assert len(package_digest(package)) == 64


def test_invalid_signature_and_ciphertext_tamper_are_rejected(sample_record, keypairs):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, _ = keypairs["recipient"]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    tampered = copy.deepcopy(package)
    tampered["ciphertext"] = ("A" if tampered["ciphertext"][0] != "A" else "B") + tampered["ciphertext"][1:]
    assert not verify_package_signature(tampered, issuer_public, "relief-org-demo")
    with pytest.raises(ValueError, match="signature"):
        decrypt_package(tampered, keypairs["recipient"][1], issuer_public, "relief-org-demo", "centre-demo")


def test_wrong_recipient_key_and_wrong_issuer_are_rejected(sample_record, keypairs):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, _ = keypairs["recipient"]
    wrong_private = keypairs["wrong"][1]
    package = create_package(sample_record, recipient_public, issuer_private, "relief-org-demo", "centre-demo")
    with pytest.raises(ValueError):
        decrypt_package(package, wrong_private, issuer_public, "relief-org-demo", "centre-demo")
    assert not verify_package_signature(package, issuer_public, "untrusted-org")


def test_malformed_package_and_invalid_record_handling(sample_record, keypairs):
    issuer_public, issuer_private = keypairs["issuer"]
    recipient_public, _ = keypairs["recipient"]
    with pytest.raises(ValueError, match="exactly"):
        create_package({"transaction_id": "only-one-field"}, recipient_public, issuer_private, "org", "centre")
    with pytest.raises(ValueError, match="JSON"):
        decrypt_package("not-json", keypairs["recipient"][1], issuer_public, "org", "centre")
    malformed = dict(sample_record, relief_amount=-10)
    with pytest.raises(ValueError, match="positive"):
        create_package(malformed, recipient_public, issuer_private, "org", "centre")

