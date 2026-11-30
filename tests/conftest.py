import pytest

from crypto.rsa import generate_keypair


@pytest.fixture(scope="session")
def keypairs():
    """Create separate 2048-bit issuer, recipient, wrong-recipient, and attacker keys once."""
    return {
        "issuer": generate_keypair(2048),
        "recipient": generate_keypair(2048),
        "wrong": generate_keypair(2048),
        "attacker": generate_keypair(2048),
    }


@pytest.fixture
def sample_record():
    return {
        "transaction_id": "RS-TEST-0001",
        "beneficiary_id": "BEN-TEST-01",
        "beneficiary_name": "Asha Example",
        "district": "Demo District",
        "state": "Assam",
        "disaster_type": "Flood",
        "relief_amount": 5000,
        "distribution_centre": "centre-demo",
        "timestamp": "2026-11-30T12:00:00+00:00",
    }

