"""Hybrid package construction using handwritten AES-GCM and RSA primitives."""

from __future__ import annotations

from datetime import datetime
import base64
import hashlib
import json
import secrets
from typing import Any

from crypto.aes import gcm_decrypt, gcm_encrypt
from crypto.rsa import RSAPrivateKey, RSAPublicKey, oaep_decrypt, oaep_encrypt, pss_sign, pss_verify

PACKAGE_VERSION = 1
ISSUER_ID = "relief-org-demo"
CENTRE_ID = "centre-demo"
MAX_CIPHERTEXT = 1_000_000
MAX_PACKAGE_BYTES = 2_000_000
MAX_AMOUNT = (1 << 53) - 1  # Exact integer range supported by Streamlit widgets.
DISASTER_TYPES = ("Flood", "Cyclone", "Earthquake", "Drought", "Other")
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


def _text(value, field):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"{field} must be non-empty printable text")
    if field in ("transaction_id", "issuer_id", "recipient_id") and len(value) > 100:
        raise ValueError(f"{field} is too long")


def _timestamp(value):
    try:
        # Python 3.10's fromisoformat needs an explicit offset for a UTC Z suffix.
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
    except ValueError as exc:
        raise ValueError("timestamp must be an ISO date and time with a timezone offset") from exc


def validate_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict) or set(record) != set(FIELDS):
        raise ValueError("record must contain exactly the documented beneficiary fields")
    for field in FIELDS:
        if field != "relief_amount":
            _text(record[field], field)
    _timestamp(record["timestamp"])
    if record["disaster_type"] not in DISASTER_TYPES:
        raise ValueError("Select a listed disaster type or Other")
    amount = record["relief_amount"]
    if type(amount) not in (int, float) or not 0 < amount <= MAX_AMOUNT:
        raise ValueError(f"relief_amount must be positive and at most {MAX_AMOUNT} rupees")
    if isinstance(amount, float) and not amount.is_integer():
        raise ValueError("relief_amount must be a whole number of rupees")
    return dict(record, relief_amount=int(amount))


def _unsigned_package(package: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in package.items() if key != "signature"}


def package_digest(package: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(_unsigned_package(package))).hexdigest()


def build_envelope(
    record: dict[str, Any], recipient_public_key: RSAPublicKey,
    issuer_id: str, recipient_id: str,
) -> dict[str, Any]:
    """Encrypt and wrap using only public recipient information."""
    normalized = validate_record(record)
    if normalized["distribution_centre"] != recipient_id:
        raise ValueError("record distribution centre does not match the package recipient")
    _text(issuer_id, "issuer_id")
    _text(recipient_id, "recipient_id")
    plaintext = canonical_json(normalized)
    if len(plaintext) > MAX_CIPHERTEXT:
        raise ValueError("beneficiary record is too large for this prototype")
    aes_key = secrets.token_bytes(16)
    nonce, ciphertext, tag = gcm_encrypt(aes_key, plaintext)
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
    return package


def sign_package(package: dict, signing_key: RSAPrivateKey) -> dict:
    unsigned = _unsigned_package(package)
    signature = pss_sign(canonical_json(unsigned), signing_key)
    return dict(unsigned, signature=base64.b64encode(signature).decode("ascii"))


def create_package(record, recipient_public_key, issuer_private_key, issuer_id, recipient_id) -> dict:
    envelope = build_envelope(record, recipient_public_key, issuer_id, recipient_id)
    return sign_package(envelope, issuer_private_key)


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contains a repeated field")
        result[key] = value
    return result


def read_package_json(value):
    if isinstance(value, dict):
        return value
    if not isinstance(value, (str, bytes)):
        raise ValueError("package must be JSON text or an object")
    if len(value) > MAX_PACKAGE_BYTES:
        raise ValueError("package exceeds the JSON size limit")
    try:
        text = value.decode("utf-8") if isinstance(value, bytes) else value
        if isinstance(value, str) and len(text.encode("utf-8")) > MAX_PACKAGE_BYTES:
            raise ValueError("package exceeds the JSON size limit")
        return json.loads(text, object_pairs_hook=_unique_fields)
    except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        raise ValueError("package is not valid UTF-8 JSON") from exc


def validate_package(package):
    if not isinstance(package, dict) or set(package) != PACKAGE_FIELDS:
        raise ValueError("package has missing or unexpected fields")
    if type(package["version"]) is not int or package["version"] != PACKAGE_VERSION:
        raise ValueError("unsupported package version")
    for name in PACKAGE_FIELDS - {"version"}:
        if not isinstance(package[name], str) or not package[name]:
            raise ValueError(f"package field {name} must be a non-empty string")
    for name in ("transaction_id", "timestamp", "issuer_id", "recipient_id"):
        _text(package[name], name)
    _timestamp(package["timestamp"])
    for name in ("nonce", "ciphertext", "tag", "encrypted_aes_key", "signature"):
        if len(package[name]) > MAX_PACKAGE_BYTES:
            raise ValueError(f"package field {name} is too large")
        try:
            decoded = base64.b64decode(package[name], validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"package field {name} is not valid base64") from exc
        if name == "nonce" and len(decoded) != 12:
            raise ValueError("invalid GCM nonce size")
        if name == "tag" and len(decoded) != 16:
            raise ValueError("invalid GCM tag size")
        if name == "ciphertext" and len(decoded) > MAX_CIPHERTEXT:
            raise ValueError("ciphertext is too large for this prototype")
    return package


def parse_package(value):
    return validate_package(read_package_json(value))


def verify_package_signature(package: dict[str, Any], trusted_issuer_public_key: RSAPublicKey, expected_issuer_id: str) -> bool:
    try:
        parsed = parse_package(package)
        if parsed["issuer_id"] != expected_issuer_id:
            return False
        return verify_signed_fields(parsed, trusted_issuer_public_key)
    except (ValueError, TypeError):
        return False


def verify_signed_fields(parsed: dict, issuer_public_key: RSAPublicKey) -> bool:
    signature = base64.b64decode(parsed["signature"], validate=True)
    return pss_verify(canonical_json(_unsigned_package(parsed)), signature, issuer_public_key)


def decrypt_package(
    package: dict[str, Any], recipient_private_key: RSAPrivateKey,
    trusted_issuer_public_key: RSAPublicKey, expected_issuer_id: str,
    expected_recipient_id: str,
) -> dict[str, Any]:
    parsed = parse_package(package)
    if parsed["issuer_id"] != expected_issuer_id or not verify_signed_fields(parsed, trusted_issuer_public_key):
        raise ValueError("issuer signature verification failed")
    if parsed["recipient_id"] != expected_recipient_id:
        raise ValueError("package is addressed to a different distribution centre")
    key = recover_aes_key(parsed, recipient_private_key)
    return decode_record(authenticate_ciphertext(parsed, key), parsed)


def recover_aes_key(parsed: dict, recipient_private_key: RSAPrivateKey) -> bytes:
    encrypted_key = base64.b64decode(parsed["encrypted_aes_key"], validate=True)
    aes_key = oaep_decrypt(encrypted_key, recipient_private_key)
    if len(aes_key) != 16:
        raise ValueError("unwrapped AES key has an invalid size")
    return aes_key


def authenticate_ciphertext(parsed: dict, aes_key: bytes) -> bytes:
    return gcm_decrypt(
        aes_key,
        base64.b64decode(parsed["nonce"], validate=True),
        base64.b64decode(parsed["ciphertext"], validate=True),
        base64.b64decode(parsed["tag"], validate=True),
    )


def decode_record(plaintext: bytes, parsed: dict) -> dict:
    try:
        record = json.loads(plaintext, object_pairs_hook=_unique_fields)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError("decrypted beneficiary record is malformed") from exc
    record = validate_record(record)
    if record["distribution_centre"] != parsed["recipient_id"]:
        raise ValueError("record distribution centre does not match the package recipient")
    if record["transaction_id"] != parsed["transaction_id"] or record["timestamp"] != parsed["timestamp"]:
        raise ValueError("package metadata does not match the encrypted record")
    return record

