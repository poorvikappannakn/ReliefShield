import pytest

from crypto.rsa import generate_keypair, modular_inverse
from rsa_lab import TeachingKey, apply_exponent, derive_key


def test_default_keys_and_ciphertext():
    key = derive_key(61, 53, 17)
    assert key == TeachingKey(3233, 3120, 17, 2753)
    assert apply_exponent(65, key.e, key.n, "Message") == 2790
    assert apply_exponent(2790, key.d, key.n, "Ciphertext") == 65
    with pytest.raises(ValueError, match="2048"):
        generate_keypair(16)


@pytest.mark.parametrize("p,q,e", [(2, 11, 3), (7, 13, 5), (17, 23, 3)])
def test_educational_round_trips(p, q, e):
    key = derive_key(p, q, e)
    assert key.n == p * q and key.phi == (p - 1) * (q - 1)
    assert key.d == modular_inverse(e, key.phi) and e * key.d % key.phi == 1
    for message in range(key.n):
        cipher = apply_exponent(message, e, key.n, "Message")
        assert cipher == pow(message, e, key.n)
        assert apply_exponent(cipher, key.d, key.n, "Ciphertext") == message


@pytest.mark.parametrize("p,q,e", [(1, 53, 17), (61, 1, 17), (61, 61, 17), (9, 53, 17),
                                   (61, 49, 17), (1009, 53, 17), (61, 53, 1), (61, 53, 3120),
                                   (61, 53, 6), (61, 53, 2.5), (3.5, 53, 17)])
def test_rejects_invalid_parameters(p, q, e):
    with pytest.raises(ValueError):
        derive_key(p, q, e)


@pytest.mark.parametrize("value", [-1, 3233, 4000, None, 1.5])
def test_out_of_range_inputs(value):
    for exponent, label in [(17, "Message"), (2753, "Ciphertext")]:
        with pytest.raises(ValueError, match=label):
            apply_exponent(value, exponent, 3233, label)
