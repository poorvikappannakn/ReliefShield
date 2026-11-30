"""Hands-on attack demonstrations that execute the real verification code."""

from __future__ import annotations

import base64
import copy
import uuid

from crypto.hybrid import canonical_json, create_package, verify_package_signature
from crypto.aes import gcm_decrypt
from crypto.rsa import RSAPrivateKey, RSAPublicKey, oaep_decrypt, pss_sign
from services.receiver import process_package


def run_attack_suite(record: dict, valid_package: dict,
                     issuer_private_key: RSAPrivateKey, issuer_public_key: RSAPublicKey,
                     recipient_private_key: RSAPrivateKey, wrong_recipient_private_key: RSAPrivateKey,
                     attacker_private_key: RSAPrivateKey, store) -> list[dict]:
    """Execute five attacks and return observed results for the UI/tests."""
    results = []

    encrypted_key = base64.b64decode(valid_package["encrypted_aes_key"])
    try:
        oaep_decrypt(encrypted_key, wrong_recipient_private_key)
        wrong_key_rejected, wrong_key_reason = False, "Unexpectedly recovered the AES key"
    except ValueError as exc:
        wrong_key_rejected, wrong_key_reason = True, str(exc)
    results.append({"attack": "Wrong recipient private key", "input": "Valid package AES key envelope",
                    "detail": "Attempt OAEP decryption using an unrelated private key",
                    "rejected": wrong_key_rejected, "reason": wrong_key_reason})

    baseline_record = dict(record)
    baseline_record["relief_amount"] = 5000
    baseline_package = create_package(baseline_record, recipient_private_key.public_key,
                                      issuer_private_key, valid_package["issuer_id"], valid_package["recipient_id"])
    altered_record = dict(baseline_record)
    altered_record["relief_amount"] = 50000
    substituted = create_package(altered_record, recipient_private_key.public_key,
                                 issuer_private_key, valid_package["issuer_id"], valid_package["recipient_id"])
    substituted["signature"] = baseline_package["signature"]
    amount_attack_rejected = not verify_package_signature(substituted, issuer_public_key, valid_package["issuer_id"])
    results.append({"attack": "Alter amount with original signature", "input": "Rs. 5,000 changed to Rs. 50,000",
                    "detail": "Substitute a freshly encrypted altered record but retain the original signature",
                    "rejected": amount_attack_rejected,
                    "reason": "The retained signature does not authenticate the substituted package" if amount_attack_rejected else "Signature unexpectedly verified"})

    forged = copy.deepcopy(valid_package)
    unsigned = {key: value for key, value in forged.items() if key != "signature"}
    forged["signature"] = base64.b64encode(pss_sign(canonical_json(unsigned), attacker_private_key)).decode("ascii")
    forgery_rejected = not verify_package_signature(forged, issuer_public_key, valid_package["issuer_id"])
    results.append({"attack": "Forged issuer request", "input": "Attacker-created RSA-PSS signature",
                    "detail": "Sign the package using an attacker's key, then check with the trusted issuer public key",
                    "rejected": forgery_rejected,
                    "reason": "Signature does not verify under the trusted issuer key" if forgery_rejected else "Forged signature unexpectedly verified"})

    replay_record = dict(record)
    replay_record["transaction_id"] = f"REPLAY-{uuid.uuid4().hex[:12]}"
    replay_package = create_package(replay_record, recipient_private_key.public_key, issuer_private_key,
                                    valid_package["issuer_id"], valid_package["recipient_id"])
    first = process_package(replay_package, recipient_private_key, issuer_public_key, store,
                            valid_package["issuer_id"], valid_package["recipient_id"])
    replay = process_package(replay_package, recipient_private_key, issuer_public_key, store,
                             valid_package["issuer_id"], valid_package["recipient_id"])
    replay_rejected = first["status"] == "approved" and replay["status"] == "duplicate"
    results.append({"attack": "Replay processed package", "input": "Resubmit the same valid package",
                    "detail": f"First attempt: {first['status']}; second attempt: {replay['status']}",
                    "rejected": replay_rejected,
                    "reason": replay["message"] if replay_rejected else f"Unexpected result: {first['status']} then {replay['status']}"})

    tampered = copy.deepcopy(valid_package)
    raw_ciphertext = bytearray(base64.b64decode(tampered["ciphertext"]))
    if raw_ciphertext:
        raw_ciphertext[0] ^= 0x01
    else:
        raw_ciphertext.append(1)
    tampered["ciphertext"] = base64.b64encode(raw_ciphertext).decode("ascii")
    signature_rejected = not verify_package_signature(tampered, issuer_public_key, valid_package["issuer_id"])
    aes_key = oaep_decrypt(encrypted_key, recipient_private_key)
    try:
        gcm_decrypt(aes_key, base64.b64decode(tampered["nonce"]), bytes(raw_ciphertext),
                    base64.b64decode(tampered["tag"]))
        gcm_rejected = False
    except ValueError:
        gcm_rejected = True
    ciphertext_rejected = signature_rejected and gcm_rejected
    results.append({"attack": "Modify encrypted ciphertext", "input": "Flip one ciphertext bit",
                    "detail": "Keep the original signature; check RSA-PSS and then AES-GCM with the recovered key",
                    "rejected": ciphertext_rejected,
                    "reason": ("RSA-PSS rejects the changed package and AES-GCM rejects the changed ciphertext tag"
                               if ciphertext_rejected else "A tampered package passed an integrity check")})
    return results

