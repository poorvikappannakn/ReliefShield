"""Hybrid package construction using handwritten AES-GCM and RSA primitives."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any

from crypto.aes import gcm_decrypt, gcm_encrypt
from crypto.rsa import RSAPrivateKey, RSAPublicKey, oaep_decrypt, oaep_encrypt, pss_sign, pss_verify

PACKAGE_VERSION = 1
FIELDS = (
    "transaction_id", "beneficiary_id", "beneficiary_name", "district", "state",
    "disaster_type", "relief_amount", "distribution_centre", "timestamp",
)
PACKAGE_FIELDS = {
    "version", "issuer_id", "recipient_id", "transaction_id", "timestamp",
    "nonce", "ciphertext", "tag", "encrypted_aes_key", "signature",
}


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def validate_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict) or set(record) != set(FIELDS):
        raise ValueError("record must contain exactly the documented beneficiary fields")
    cleaned: dict[str, Any] = {}
    for field in FIELDS:
        value = record[field]
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise ValueError(f"{field} has an invalid type")
        cleaned[field] = value
    for field in FIELDS:
        if field != "relief_amount" and not str(cleaned[field]).strip():
            raise ValueError(f"{field} cannot be empty")
    amount = cleaned["relief_amount"]
    if not isinstance(amount, (int, float)) or amount <= 0:
        raise ValueError("relief_amount must be a positive number")
    if isinstance(amount, float) and not amount.is_integer():
        raise ValueError("relief_amount must be a whole number of rupees")
    cleaned["relief_amount"] = int(amount)
    if len(str(cleaned["transaction_id"])) > 100:
        raise ValueError("transaction_id is too long")
    return cleaned


def _unsigned_package(package: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in package.items() if key != "signature"}


def package_digest(package: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(_unsigned_package(package))).hexdigest()


def create_package(
    record: dict[str, Any], recipient_public_key: RSAPublicKey,
    issuer_private_key: RSAPrivateKey, issuer_id: str, recipient_id: str,
) -> dict[str, Any]:
    """Encrypt the record, wrap its fresh AES key, then sign all package fields."""
    normalized = validate_record(record)
    aes_key = secrets.token_bytes(16)
    nonce, ciphertext, tag = gcm_encrypt(aes_key, canonical_json(normalized))
    package = {
        "version": PACKAGE_VERSION,
        "issuer_id": issuer_id,
        "recipient_id": recipient_id,
        "transaction_id": normalized["transaction_id"],
        "timestamp": normalized["timestamp"],
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "encrypted_aes_key": base64.b64encode(oaep_encrypt(aes_key, recipient_public_key)).decode("ascii"),
    }
    package["signature"] = base64.b64encode(pss_sign(canonical_json(package), issuer_private_key)).decode("ascii")
    return package


def parse_package(value: str | bytes | dict[str, Any]) -> dict[str, Any]:
    """Parse the JSON package and reject missing, extra, or malformed fields."""
    if isinstance(value, dict):
        package = value
    else:
        try:
            package = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
            raise ValueError("package is not valid JSON") from exc
    if not isinstance(package, dict) or set(package) != PACKAGE_FIELDS:
        raise ValueError("package has missing or unexpected fields")
    if package["version"] != PACKAGE_VERSION:
        raise ValueError("unsupported package version")
    for name in PACKAGE_FIELDS - {"version"}:
        if not isinstance(package[name], str) or not package[name]:
            raise ValueError(f"package field {name} must be a non-empty string")
    for name in ("nonce", "ciphertext", "tag", "encrypted_aes_key", "signature"):
        try:
            decoded = base64.b64decode(package[name], validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"package field {name} is not valid base64") from exc
        if name == "nonce" and len(decoded) != 12:
            raise ValueError("invalid GCM nonce size")
        if name == "tag" and len(decoded) != 16:
            raise ValueError("invalid GCM tag size")
        if name == "ciphertext" and len(decoded) > 1_000_000:
            raise ValueError("ciphertext is too large for this prototype")
    return package


def verify_package_signature(package: dict[str, Any], trusted_issuer_public_key: RSAPublicKey, expected_issuer_id: str) -> bool:
    try:
        parsed = parse_package(package)
        if parsed["issuer_id"] != expected_issuer_id:
            return False
        signature = base64.b64decode(parsed["signature"], validate=True)
        return pss_verify(canonical_json(_unsigned_package(parsed)), signature, trusted_issuer_public_key)
    except (ValueError, TypeError):
        return False


def decrypt_package(
    package: dict[str, Any], recipient_private_key: RSAPrivateKey,
    trusted_issuer_public_key: RSAPublicKey, expected_issuer_id: str,
    expected_recipient_id: str,
) -> dict[str, Any]:
    parsed = parse_package(package)
    if parsed["recipient_id"] != expected_recipient_id:
        raise ValueError("package is addressed to a different distribution centre")
    if not verify_package_signature(parsed, trusted_issuer_public_key, expected_issuer_id):
        raise ValueError("issuer signature verification failed")
    encrypted_key = base64.b64decode(parsed["encrypted_aes_key"], validate=True)
    aes_key = oaep_decrypt(encrypted_key, recipient_private_key)
    if len(aes_key) != 16:
        raise ValueError("unwrapped AES key has an invalid size")
    plaintext = gcm_decrypt(
        aes_key,
        base64.b64decode(parsed["nonce"], validate=True),
        base64.b64decode(parsed["ciphertext"], validate=True),
        base64.b64decode(parsed["tag"], validate=True),
    )
    try:
        record = json.loads(plaintext)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("decrypted beneficiary record is malformed") from exc
    record = validate_record(record)
    if record["transaction_id"] != parsed["transaction_id"] or record["timestamp"] != parsed["timestamp"]:
        raise ValueError("package metadata does not match the encrypted record")
    return record

