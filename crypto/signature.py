"""Convenience wrappers for the project's RSA-PSS signing primitives."""

from crypto.rsa import RSAPrivateKey, RSAPublicKey, pss_sign, pss_verify


def sign_message(message: bytes, private_key: RSAPrivateKey) -> bytes:
    return pss_sign(message, private_key)


def verify_message(message: bytes, signature: bytes, public_key: RSAPublicKey) -> bool:
    return pss_verify(message, signature, public_key)

