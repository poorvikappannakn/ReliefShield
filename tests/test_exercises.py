import base64
import copy
from pathlib import Path

import pytest

from crypto.hybrid import CENTRE_ID, ISSUER_ID, create_package
from services.attack_simulator import (
    ReplayExercise, attempt_access, check_amount, check_ciphertext, check_signer, run_attack_suite,
)


@pytest.fixture
def baseline(sample_record, keypairs):
    record = dict(sample_record, relief_amount=7654)
    package = create_package(record, keypairs["recipient"][0], keypairs["issuer"][1], ISSUER_ID, CENTRE_ID)
    original = copy.deepcopy((record, package))
    yield record, package
    assert (record, package) == original


def test_selected_private_keys_and_stage_reachability(baseline, keypairs):
    record, package = baseline
    trusted = keypairs["issuer"][0]
    good = attempt_access(package, keypairs["recipient"][1], trusted)
    assert good["oaep"] and good["gcm"] and good["record"] == record
    wrong = attempt_access(package, keypairs["wrong"][1], trusted)
    assert wrong["oaep"] is False and wrong["gcm"] is None and wrong["record"] is None
    assert "OAEP" in wrong["reason"]
    assert set(good) == {"oaep", "gcm", "record", "reason"}


def test_amount_substitution_and_control(baseline, keypairs, monkeypatch):
    from services import attack_simulator

    record, package = baseline
    candidates = []
    actual_verify = attack_simulator.verify_package_signature

    def capture(candidate, key, issuer):
        candidates.append(candidate)
        return actual_verify(candidate, key, issuer)

    monkeypatch.setattr(attack_simulator, "verify_package_signature", capture)
    keys = keypairs["recipient"][0], keypairs["issuer"][0]
    control = check_amount(record, package, 7654, *keys)
    altered = check_amount(record, package, 12000, *keys)
    assert control["verified"] and candidates[0] == package
    assert not altered["verified"] and altered["signature_retained"]
    assert candidates[1]["signature"] == package["signature"]
    assert candidates[1]["ciphertext"] != package["ciphertext"]
    assert altered["original"] == 7654 and altered["submitted"] == 12000
    with pytest.raises(ValueError):
        check_amount(record, package, 0, *keys)


def test_signing_identities_are_independent_of_trust(baseline, keypairs):
    _, package = baseline
    trusted, signing = keypairs["issuer"]
    good = check_signer(package, signing, trusted)
    assert good["verified"] and good["signature"] != package["signature"]
    assert not check_signer(package, keypairs["attacker"][1], trusted)["verified"]
    assert not check_signer(dict(package, issuer_id="different"), signing, trusted)["verified"]


def test_replay_counts_quick_run_and_cleanup(baseline, keypairs):
    record, package = baseline
    trusted, signing = keypairs["issuer"]
    private = keypairs["recipient"][1]
    for cycle in range(2):
        exercise = ReplayExercise(package)
        path = Path(exercise.store.path)
        try:
            assert exercise.approvals == exercise.approved_amount == 0
            assert exercise.submit(private, trusted)["status"] == "approved"
            if cycle == 0:
                run_attack_suite(record, package, signing, trusted, private, keypairs["wrong"][1],
                                 keypairs["attacker"][1])
            assert [exercise.submit(private, trusted)["status"] for _ in range(2)] == ["duplicate"] * 2
            assert exercise.approvals == 1 and exercise.approved_amount == record["relief_amount"]
            assert len(exercise.store.history()) == 3
        finally:
            exercise.close()
        assert not path.exists()


def test_ciphertext_controls_and_independent_results(baseline, keypairs):
    _, package = baseline
    keys = keypairs["recipient"][1], keypairs["issuer"][0]
    raw = base64.b64decode(package["ciphertext"])
    control = check_ciphertext(package, *keys, flip=False)
    assert control["pss"] and control["gcm"] and control["before"] == control["after"]
    for index, bit in [(0, 0), (len(raw) - 1, 7)]:
        changed = check_ciphertext(package, *keys, index, bit)
        expected = bytearray(raw)
        expected[index] ^= 1 << bit
        assert changed["original_hex"] == raw.hex(" ")
        assert bytes.fromhex(changed["submitted_hex"]) == expected
        assert changed["pss"] is False and changed["gcm"] is False
    signature_only = dict(package, signature=base64.b64encode(bytes(256)).decode())
    independent = check_ciphertext(signature_only, *keys, flip=False)
    assert independent["pss"] is False and independent["gcm"] is True
    with pytest.raises(ValueError):
        check_ciphertext(package, *keys, len(raw), 0)
    with pytest.raises(ValueError):
        check_ciphertext(package, *keys, 0, 8)
