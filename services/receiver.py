"""Signature-first verification and atomic simulated payment decisions."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib

from crypto.hybrid import (
    CENTRE_ID, ISSUER_ID, authenticate_ciphertext, decode_record, read_package_json,
    recover_aes_key, validate_package, verify_signed_fields,
)
from database.db import TransactionStore


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _verify_package(package_value, recipient_private_key, trusted_issuer_public_key,
                    store, expected_issuer_id, expected_recipient_id):
    names = ("Package parsing", "Package structure", "Trusted issuer", "RSA-PSS signature",
             "Recipient identity", "Replay check", "RSA-OAEP key recovery", "AES-GCM authentication",
             "Beneficiary record", "Payment decision")
    stages = {name: {"stage": name, "ok": None, "detail": "Not reached"} for name in names}
    txid = None

    @contextmanager
    def check(name, success):
        try:
            yield
        except (ValueError, TypeError, KeyError) as exc:
            stages[name].update(ok=False, detail=str(exc))
            raise
        else:
            stages[name].update(ok=True, detail=success)

    def outcome(status, message, record=None):
        return {"status": status, "message": message, "stages": list(stages.values()), "record": record}

    try:
        with check("Package parsing", "Read the package input"):
            package = read_package_json(package_value)
        with check("Package structure", "Required fields, types and encodings validated"):
            validate_package(package)
        with check("Trusted issuer", "Issuer ID matches the configured organization"):
            if package["issuer_id"] != expected_issuer_id:
                raise ValueError("unrecognized issuer identity")
        with check("RSA-PSS signature", "Verified using the configured issuer public key"):
            if not verify_signed_fields(package, trusted_issuer_public_key):
                raise ValueError("issuer signature verification failed")
        txid = package["transaction_id"]  # Only log an ID after authenticating it.
        with check("Recipient identity", "Signed recipient matches this centre"):
            if package["recipient_id"] != expected_recipient_id:
                raise ValueError("package is addressed to a different distribution centre")
        if store.has_processed(txid):
            detail = "Transaction ID was already approved"
            store.record_attempt(txid, _now(), "duplicate", detail)
            stages["Replay check"].update(ok=False, detail=detail)
            return outcome("duplicate", detail)
        stages["Replay check"].update(ok=True, detail="No earlier approval for this transaction ID")
        with check("RSA-OAEP key recovery", "Recovered a 128-bit AES key"):
            key = recover_aes_key(package, recipient_private_key)
        with check("AES-GCM authentication", "Authenticated the ciphertext before releasing plaintext"):
            plaintext = authenticate_ciphertext(package, key)
        with check("Beneficiary record", "Validated fields, centre, transaction ID and timestamp"):
            record = decode_record(plaintext, package)
        return outcome("verified", "Cryptographic verification succeeded. Payment authorization is pending.", record)
    except (ValueError, TypeError, KeyError) as exc:
        store.record_attempt(txid, _now(), "rejected", str(exc))
        return outcome("rejected", str(exc))


def input_digest(package_text: str) -> str:
    """Bind review to every UTF-8 input byte, including signature and whitespace."""
    return hashlib.sha256(package_text.encode("utf-8")).hexdigest()


def verify_for_review(package_text: str, recipient_key, trusted_key, store):
    result = _verify_package(package_text, recipient_key, trusted_key, store, ISSUER_ID, CENTRE_ID)
    if result["status"] == "verified":
        result["input_digest"] = input_digest(package_text)
        store.record_attempt(result["record"]["transaction_id"], _now(), "verified", result["message"])
    return result


def authorize_payment(package_text, review, recipient_key, trusted_key, store, *, approve: bool):
    if review.get("status") != "verified" or review.get("input_digest") != input_digest(package_text):
        raise ValueError("Verify this package before authorizing a payment")
    # Recheck the submitted bytes and current ledger. Never use the displayed record to pay.
    return process_package(package_text, recipient_key, trusted_key, store, approve=approve)


def process_package(package_value, recipient_private_key, trusted_issuer_public_key,
                    store: TransactionStore, expected_issuer_id=ISSUER_ID,
                    expected_recipient_id=CENTRE_ID, *, approve: bool):
    """Verify and apply one decision. Also used by the isolated replay exercises."""
    if type(approve) is not bool:
        raise ValueError("Select an explicit payment decision")
    result = _verify_package(package_value, recipient_private_key, trusted_issuer_public_key,
                             store, expected_issuer_id, expected_recipient_id)
    if result["status"] != "verified":
        return result
    txid = result["record"]["transaction_id"]
    if not approve:
        status, detail = "rejected", "Operator rejected the simulated payment"
        store.record_attempt(txid, _now(), status, detail)
    elif store.approve_once(txid, _now()):
        status, detail = "approved", "Payment approved once in simulation"
    else:
        status, detail = "duplicate", "Transaction ID was approved concurrently"
        result["record"] = None
    result["stages"][-1].update(ok=status == "approved", detail=detail)
    result.update(status=status, message=detail)
    return result

