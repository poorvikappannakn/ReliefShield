"""Relief organization workflow for creating secure payment packages."""

from crypto.hybrid import CENTRE_ID, ISSUER_ID, create_package
from crypto.rsa import RSAPrivateKey, RSAPublicKey


def issue_payment(record, recipient_public_key: RSAPublicKey, issuer_private_key: RSAPrivateKey,
                  issuer_id: str = ISSUER_ID, recipient_id: str = CENTRE_ID) -> dict:
    return create_package(record, recipient_public_key, issuer_private_key, issuer_id, recipient_id)

