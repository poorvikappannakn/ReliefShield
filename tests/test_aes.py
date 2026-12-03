import pytest

from crypto import aes
from crypto.aes import decrypt_block, encrypt_block, gcm_decrypt, gcm_encrypt


def test_aes128_fips197_known_answer_vector():
    # FIPS 197 Appendix C.1: AES-128 block known-answer test.
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert encrypt_block(plaintext, key) == expected
    assert decrypt_block(expected, key) == plaintext


def test_aes_block_round_trip_multiple_inputs():
    key = bytes(range(16))
    for block in (bytes(16), bytes(range(16)), bytes(reversed(range(16)))):
        assert decrypt_block(encrypt_block(block, key), key) == block


def test_aes_gcm_nist_known_answer_vector():
    # NIST SP 800-38D test case 2: one all-zero plaintext block.
    key = bytes(16)
    nonce = bytes(12)
    plaintext = bytes(16)
    expected_ciphertext = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
    expected_tag = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
    assert gcm_encrypt(key, plaintext, nonce=nonce) == (nonce, expected_ciphertext, expected_tag)
    assert gcm_decrypt(key, nonce, expected_ciphertext, expected_tag) == plaintext


def test_gcm_authenticates_ciphertext_and_aad():
    key = bytes(range(16))
    nonce, ciphertext, tag = gcm_encrypt(key, b"relief record", aad=b"package header")
    assert gcm_decrypt(key, nonce, ciphertext, tag, aad=b"package header") == b"relief record"
    with pytest.raises(ValueError, match="authentication"):
        gcm_decrypt(key, nonce, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), tag, aad=b"package header")
    with pytest.raises(ValueError, match="authentication"):
        gcm_decrypt(key, nonce, ciphertext, tag, aad=b"changed header")


def test_aes_rejects_bad_lengths():
    with pytest.raises(ValueError):
        encrypt_block(b"short", bytes(16))
    with pytest.raises(ValueError):
        encrypt_block(bytes(16), bytes(15))
    with pytest.raises(ValueError):
        gcm_encrypt(bytes(16), b"", nonce=bytes(11))


def test_gcm_counter_limit_for_both_directions(monkeypatch):
    max_bytes = 2**36 - 32
    aes._validate_gcm_payload_length(max_bytes)

    class Oversize:
        def __len__(self):
            return max_bytes + 1

    def unexpected_block(*args):
        pytest.fail("An oversized payload reached AES block processing")

    monkeypatch.setattr(aes, "encrypt_block", unexpected_block)
    with pytest.raises(ValueError, match="GCM payload is too long"):
        gcm_encrypt(bytes(16), Oversize(), nonce=bytes(12))
    with pytest.raises(ValueError, match="GCM payload is too long"):
        gcm_decrypt(bytes(16), bytes(12), Oversize(), bytes(16))

