import pytest

from crypto import rsa
from crypto.rsa import (
    extended_gcd, gcd, is_probable_prime, modular_exponentiation, modular_inverse,
    oaep_decrypt, oaep_encrypt, pss_sign, pss_verify,
)


def test_rsa_integer_math():
    assert gcd(252, 105) == 21
    common, x, y = extended_gcd(240, 46)
    assert common == 2 and 240 * x + 46 * y == common
    assert (17 * modular_inverse(17, 3120)) % 3120 == 1
    assert modular_exponentiation(4, 13, 497) == pow(4, 13, 497)
    assert is_probable_prime(104729)
    assert not is_probable_prime(104729 * 3)


@pytest.mark.parametrize("exponent", [-3, 0, 1, 2, 65536, True, 3.0, None])
def test_prime_generation_validates_exponent_before_sampling(exponent, monkeypatch):
    def unexpected_sample(bits):
        pytest.fail("An invalid exponent reached prime generation")

    monkeypatch.setattr(rsa.secrets, "randbits", unexpected_sample)
    with pytest.raises(ValueError, match="public exponent"):
        rsa.generate_prime(16, e=exponent)


def test_rsa_2048_keypair_and_oaep_round_trip(keypairs):
    public_key, private_key = keypairs["recipient"]
    assert public_key.n.bit_length() == 2048
    assert private_key.public_key == public_key
    message = bytes(range(16))
    ciphertext = oaep_encrypt(message, public_key)
    assert len(ciphertext) == 256
    assert oaep_decrypt(ciphertext, private_key) == message


def test_rsa_oaep_rejects_wrong_key_and_oversized_message(keypairs):
    public_key, _ = keypairs["recipient"]
    _, wrong_private = keypairs["wrong"]
    ciphertext = oaep_encrypt(b"fresh AES key", public_key)
    try:
        recovered = oaep_decrypt(ciphertext, wrong_private)
    except ValueError:
        pass
    else:
        assert recovered != b"fresh AES key"
    try:
        oaep_encrypt(bytes(191), public_key)
    except ValueError as exc:
        assert "too long" in str(exc)
    else:
        raise AssertionError("OAEP must reject overlong input for RSA-2048/SHA-256")


def test_pss_valid_signature_and_tamper_rejection(keypairs):
    public_key, private_key = keypairs["issuer"]
    message = b"signed transaction authorization"
    signature = pss_sign(message, private_key)
    assert pss_verify(message, signature, public_key)
    assert not pss_verify(message + b" altered", signature, public_key)
    assert not pss_verify(message, signature[:-1] + bytes([signature[-1] ^ 1]), public_key)

