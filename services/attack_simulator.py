"""Local exercises on synthetic packages. Only replay requires storage."""

from pathlib import Path
from tempfile import TemporaryDirectory
import base64

from crypto.hybrid import (
    CENTRE_ID, ISSUER_ID, MAX_AMOUNT, authenticate_ciphertext, build_envelope, decode_record,
    parse_package, recover_aes_key, sign_package, verify_package_signature,
)
from database.db import TransactionStore
from services.receiver import process_package


def attempt_access(package, recipient_key, trusted_key):
    """Keep secret material local and distinguish unattempted stages from failures."""
    result = {"oaep": None, "gcm": None, "record": None, "reason": ""}
    if not verify_package_signature(package, trusted_key, ISSUER_ID):
        result["reason"] = "Issuer signature or identity failed verification."
        return result
    if package["recipient_id"] != CENTRE_ID:
        result["reason"] = "The signed package addresses a different centre."
        return result
    try:
        key = recover_aes_key(package, recipient_key)
    except ValueError as exc:
        result.update(oaep=False, reason=str(exc))
        return result
    result["oaep"] = True
    try:
        plaintext = authenticate_ciphertext(package, key)
    except ValueError as exc:
        result.update(gcm=False, reason=str(exc))
        return result
    result["gcm"] = True
    try:
        result["record"] = decode_record(plaintext, package)
        result["reason"] = "The selected key recovered the AES key and the record passed authentication and validation."
    except ValueError as exc:
        result["reason"] = str(exc)
    return result


def check_amount(record, package, amount, recipient_public_key, trusted_key):
    original = record["relief_amount"]
    if type(amount) is not int or amount <= 0:
        raise ValueError("Enter a positive whole number of rupees.")
    candidate = package
    if amount != original:
        candidate = build_envelope(dict(record, relief_amount=amount), recipient_public_key,
                                   package["issuer_id"], package["recipient_id"])
        candidate["signature"] = package["signature"]
    verified = verify_package_signature(candidate, trusted_key, ISSUER_ID)
    return {"original": original, "submitted": amount, "signature_retained": candidate["signature"] == package["signature"],
            "verified": verified, "reason": "The original signature authenticates this envelope." if verified
            else "The original signature does not authenticate the submitted envelope."}


def check_signer(package, signing_key, trusted_key):
    signed = sign_package(package, signing_key)
    verified = verify_package_signature(signed, trusted_key, ISSUER_ID)
    return {"signature": signed["signature"], "verified": verified, "trusted_issuer": ISSUER_ID,
            "reason": "Authenticated under the trusted issuer key." if verified
            else "The signature or issuer identity failed the trusted issuer check."}


class ReplayExercise:
    """A single fixed package and its own disposable SQLite ledger."""

    def __init__(self, package):
        self.package = dict(package)
        self.directory = TemporaryDirectory(prefix="reliefshield-replay-")
        self.store = TransactionStore(Path(self.directory.name) / "replay.sqlite3")
        self.approved_amount = 0

    def close(self):
        self.directory.cleanup()

    def submit(self, recipient_key, trusted_key):
        result = process_package(self.package, recipient_key, trusted_key, self.store, ISSUER_ID, CENTRE_ID, approve=True)
        if result["status"] == "approved":
            self.approved_amount = result["record"]["relief_amount"]
        return result

    @property
    def approvals(self):
        return int(self.store.has_processed(self.package["transaction_id"]))


def check_ciphertext(package, recipient_key, trusted_key, index=0, bit=0, *, flip=True):
    parsed = parse_package(package)
    original = base64.b64decode(parsed["ciphertext"], validate=True)
    if not 0 <= index < len(original) or not 0 <= bit <= 7:
        raise ValueError("Choose a byte in the ciphertext and a bit between 0 and 7.")
    modified = bytearray(original)
    if flip:
        modified[index] ^= 1 << bit
    candidate = dict(parsed, ciphertext=base64.b64encode(modified).decode("ascii"))
    verified = verify_package_signature(candidate, trusted_key, ISSUER_ID)
    result = {"original_hex": original.hex(" "), "submitted_hex": modified.hex(" "),
              "index": index, "bit": bit, "before": original[index], "after": modified[index],
              "pss": verified, "gcm": None, "reason": ""}
    # This second, independent check is confined to the diagnostic page.
    try:
        key = recover_aes_key(parsed, recipient_key)
    except ValueError as exc:
        result["reason"] = str(exc)
        return result
    try:
        authenticate_ciphertext(candidate, key)
        result.update(gcm=True, reason="AES-GCM authenticated the submitted ciphertext.")
    except ValueError as exc:
        result.update(gcm=False, reason=str(exc))
    return result


def run_attack_suite(record, valid_package, issuer_private_key, issuer_public_key,
                     recipient_private_key, wrong_recipient_private_key, attacker_private_key,
                     store=None):
    """Quick presets. The legacy store argument is accepted but never used for writes."""
    access = attempt_access(valid_package, wrong_recipient_private_key, issuer_public_key)
    original_amount = record["relief_amount"]
    alternative = original_amount * 10 if original_amount <= MAX_AMOUNT // 10 else original_amount - 1
    amount = check_amount(record, valid_package, alternative,
                          recipient_private_key.public_key, issuer_public_key)
    signer = check_signer(valid_package, attacker_private_key, issuer_public_key)
    trusted_signer = check_signer(valid_package, issuer_private_key, issuer_public_key)
    exercise = ReplayExercise(valid_package)
    try:
        first = exercise.submit(recipient_private_key, issuer_public_key)
        second = exercise.submit(recipient_private_key, issuer_public_key)
    finally:
        exercise.close()
    cipher = check_ciphertext(valid_package, recipient_private_key, issuer_public_key)

    def summary(name, original_input, rejected, detail):
        return {"attack": name, "input": original_input, "rejected": rejected, "detail": detail, "reason": detail}

    return [
        summary("Unauthorized access", "Issued key envelope and unrelated recipient", access["oaep"] is False, access["reason"]),
        summary("Amount substitution", f"Rs. {original_amount}", not amount["verified"],
                f"Rs. {amount['original']} to Rs. {amount['submitted']}. {amount['reason']}"),
        summary("Forged request", "Trusted and attacker signing identities", trusted_signer["verified"] and not signer["verified"],
                f"Trusted signature verified = {trusted_signer['verified']}. {signer['reason']}"),
        summary("Replay", valid_package["transaction_id"], first["status"] == "approved" and second["status"] == "duplicate",
                f"First submission {first['status']}. Second submission {second['status']}."),
        summary("Ciphertext modification", "Byte 0, bit 0", cipher["pss"] is False and cipher["gcm"] is False,
                f"RSA-PSS verified = {cipher['pss']}. AES-GCM authenticated = {cipher['gcm']}. {cipher['reason']}"),
    ]

