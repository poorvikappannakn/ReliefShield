"""Distribution-centre verification, decryption, and replay-protected approval."""

from __future__ import annotations

from datetime import datetime, timezone

from crypto.hybrid import decrypt_package, parse_package, verify_package_signature
from crypto.rsa import RSAPrivateKey, RSAPublicKey
from database.db import TransactionStore


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def process_package(
    package_value,
    recipient_private_key: RSAPrivateKey,
    trusted_issuer_public_key: RSAPublicKey,
    store: TransactionStore,
    expected_issuer_id: str = "relief-org-demo",
    expected_recipient_id: str = "centre-demo",
    approve: bool = True,
) -> dict:
    """Run the receive stages and persist only transaction IDs/status attempts."""
    txid = None
    stages = []
    record = None
    try:
        package = parse_package(package_value)
        txid = package.get("transaction_id")
        signature_ok = verify_package_signature(package, trusted_issuer_public_key, expected_issuer_id)
        stages.append({"stage": "Issuer signature", "ok": signature_ok,
                       "detail": "Verified with trusted issuer key" if signature_ok else "Signature or issuer identity is invalid"})
        if not signature_ok:
            raise ValueError("issuer signature verification failed")
        recipient_ok = package["recipient_id"] == expected_recipient_id
        stages.append({"stage": "Recipient", "ok": recipient_ok,
                       "detail": "Package is addressed to this centre" if recipient_ok else "Package is addressed to another centre"})
        if not recipient_ok:
            raise ValueError("package is addressed to a different distribution centre")
        duplicate = store.has_processed(txid)
        stages.append({"stage": "Replay check", "ok": not duplicate,
                       "detail": "Transaction ID is new" if not duplicate else "Transaction ID was already approved"})
        if duplicate:
            store.record_attempt(txid, _now(), "duplicate", "Previously approved transaction package was replayed")
            return {"status": "duplicate", "stages": stages, "record": None,
                    "message": "Duplicate transaction rejected; payment was not processed again"}
        record = decrypt_package(package, recipient_private_key, trusted_issuer_public_key,
                                 expected_issuer_id, expected_recipient_id)
        stages.append({"stage": "AES key and record", "ok": True,
                       "detail": "RSA-OAEP key recovery and AES-GCM authentication succeeded"})
        stages.append({"stage": "Record validation", "ok": True,
                       "detail": "Required fields and package metadata match"})
        if not approve:
            store.record_attempt(txid, _now(), "rejected", "Operator rejected the simulated payment")
            return {"status": "rejected", "stages": stages, "record": record,
                    "message": "Payment rejected by the operator"}
        approved = store.approve_once(txid, _now())
        if approved:
            stages.append({"stage": "Payment decision", "ok": True, "detail": "Approved once in simulation"})
            return {"status": "approved", "stages": stages, "record": record,
                    "message": "Payment approved in simulation"}
        stages.append({"stage": "Payment decision", "ok": False, "detail": "Transaction was approved concurrently"})
        return {"status": "duplicate", "stages": stages, "record": record,
                "message": "Duplicate transaction rejected"}
    except (ValueError, TypeError, KeyError) as exc:
        store.record_attempt(txid, _now(), "rejected", str(exc))
        if not any(stage["stage"] == "Decryption / validation" for stage in stages):
            stages.append({"stage": "Decryption / validation", "ok": False, "detail": str(exc)})
        return {"status": "rejected", "stages": stages, "record": record,
                "message": f"Rejected: {exc}"}

