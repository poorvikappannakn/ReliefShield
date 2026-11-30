"""Relief organization workflow for creating secure payment packages."""

from crypto.hybrid import create_package
from crypto.rsa import RSAPrivateKey, RSAPublicKey


def issue_payment(record, recipient_public_key: RSAPublicKey, issuer_private_key: RSAPrivateKey,
                  issuer_id: str = "relief-org-demo", recipient_id: str = "centre-demo") -> dict:
    return create_package(record, recipient_public_key, issuer_private_key, issuer_id, recipient_id)

