"""A small, readable AES-128 and AES-GCM implementation for education.

AES block operations and the GCM construction are implemented here rather than
delegated to a cryptography package. Python is not constant-time, so this code
is suitable for learning and a classroom prototype, not production secrets.
"""

from __future__ import annotations

import hmac
import secrets
from typing import NamedTuple

BLOCK_SIZE = 16
AES128_KEY_SIZE = 16
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16

SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
INV_SBOX = tuple(SBOX.index(value) for value in range(256))
RCON = (0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36)


def _xtime(value: int) -> int:
    return ((value << 1) ^ (0x1B if value & 0x80 else 0)) & 0xFF


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


class ExpansionCore(NamedTuple):
    rotated: bytes
    substituted: bytes
    rcon: int
    transformed: bytes


class RoundStep(NamedTuple):
    round_number: int
    operation: str
    before: bytes
    after: bytes


def expand_key(key: bytes, *, cores: list[ExpansionCore] | None = None) -> bytes:
    """Expand a 16-byte AES key into the 176 bytes for 11 round keys."""
    if len(key) != AES128_KEY_SIZE:
        raise ValueError("AES-128 keys must contain exactly 16 bytes")
    expanded = list(key)
    generated = AES128_KEY_SIZE
    round_index = 1
    while generated < 176:
        temp = expanded[-4:]
        if generated % 16 == 0:
            rotated = temp[1:] + temp[:1]
            temp = [SBOX[x] for x in rotated]
            if cores is not None:
                substituted = bytes(temp)
            temp[0] ^= RCON[round_index]
            if cores is not None:
                cores.append(ExpansionCore(bytes(rotated), substituted, RCON[round_index], bytes(temp)))
            round_index += 1
        for item in temp:
            expanded.append(expanded[generated - 16] ^ item)
            generated += 1
    return bytes(expanded)


def _add_round_key(state: list[int], round_key: bytes) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: list[int], box: tuple[int, ...]) -> None:
    for i, value in enumerate(state):
        state[i] = box[value]


def _shift_rows(state: list[int]) -> None:
    # State bytes are column-major: index = 4 * column + row.
    old = state[:]
    for row in range(4):
        for col in range(4):
            state[4 * col + row] = old[4 * ((col + row) % 4) + row]


def _inv_shift_rows(state: list[int]) -> None:
    old = state[:]
    for row in range(4):
        for col in range(4):
            state[4 * col + row] = old[4 * ((col - row) % 4) + row]


def _mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i + 4]
        state[i] = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
        state[i + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
        state[i + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
        state[i + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)


def _inv_mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i + 4]
        state[i] = _gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9)
        state[i + 1] = _gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13)
        state[i + 2] = _gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11)
        state[i + 3] = _gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14)


def _apply_step(trace, number, name, state, transform, *args):
    """Only an explicit lab caller receives snapshots of the working state."""
    if trace is None:
        transform(state, *args)
        return
    before = bytes(state)
    transform(state, *args)
    trace.append(RoundStep(number, name, before, bytes(state)))


def encrypt_block(block: bytes, key: bytes, *, trace: list[RoundStep] | None = None) -> bytes:
    """Encrypt one 16-byte block with AES-128 (no block padding)."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("AES block must contain exactly 16 bytes")
    keys = expand_key(key)
    state = list(block)
    _apply_step(trace, 0, "AddRoundKey", state, _add_round_key, keys[:16])
    for number in range(1, 11):
        _apply_step(trace, number, "SubBytes", state, _sub_bytes, SBOX)
        _apply_step(trace, number, "ShiftRows", state, _shift_rows)
        if number < 10:
            _apply_step(trace, number, "MixColumns", state, _mix_columns)
        _apply_step(trace, number, "AddRoundKey", state, _add_round_key, keys[16 * number:16 * (number + 1)])
    return bytes(state)


def decrypt_block(block: bytes, key: bytes, *, trace: list[RoundStep] | None = None) -> bytes:
    """Decrypt one 16-byte AES-128 block (no block padding)."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("AES block must contain exactly 16 bytes")
    keys = expand_key(key)
    state = list(block)
    _apply_step(trace, 0, "AddRoundKey", state, _add_round_key, keys[160:176])
    for number in range(1, 11):
        offset = 16 * (10 - number)
        _apply_step(trace, number, "InvShiftRows", state, _inv_shift_rows)
        _apply_step(trace, number, "InvSubBytes", state, _sub_bytes, INV_SBOX)
        _apply_step(trace, number, "AddRoundKey", state, _add_round_key, keys[offset:offset + 16])
        if number < 10:
            _apply_step(trace, number, "InvMixColumns", state, _inv_mix_columns)
    return bytes(state)


def _inc32(counter: bytes) -> bytes:
    return counter[:12] + ((int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _ghash_multiply(x: int, y: int) -> int:
    """Multiply two field elements in GF(2^128), using GCM's bit order."""
    result = 0
    value = y
    reduction = 0xE1000000000000000000000000000000
    for bit in range(128):
        if (x >> (127 - bit)) & 1:
            result ^= value
        value = (value >> 1) ^ (reduction if value & 1 else 0)
    return result


def _ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    if len(aad) * 8 >= 1 << 64 or len(ciphertext) * 8 >= 1 << 64:
        raise ValueError("GCM input is too long")
    chunks = []
    for data in (aad, ciphertext):
        chunks.extend(data[i:i + 16].ljust(16, b"\0") for i in range(0, len(data), 16))
    chunks.append((len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big"))
    y = 0
    h_int = int.from_bytes(h, "big")
    for chunk in chunks:
        y = _ghash_multiply(y ^ int.from_bytes(chunk, "big"), h_int)
    return y.to_bytes(16, "big")


def _validate_gcm_payload_length(length: int) -> None:
    if length > ((1 << 32) - 2) * BLOCK_SIZE:
        raise ValueError("GCM payload is too long")


def gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", nonce: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Return (nonce, ciphertext, tag) for AES-128-GCM."""
    if len(key) != AES128_KEY_SIZE:
        raise ValueError("AES-128 keys must contain exactly 16 bytes")
    nonce = secrets.token_bytes(GCM_NONCE_SIZE) if nonce is None else nonce
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError("GCM nonce must contain exactly 12 bytes")
    _validate_gcm_payload_length(len(plaintext))
    h = encrypt_block(bytes(BLOCK_SIZE), key)
    j0 = nonce + b"\0\0\0\1"
    counter = j0
    output = bytearray()
    for offset in range(0, len(plaintext), BLOCK_SIZE):
        counter = _inc32(counter)
        stream = encrypt_block(counter, key)
        chunk = plaintext[offset:offset + BLOCK_SIZE]
        output.extend(a ^ b for a, b in zip(chunk, stream))
    ciphertext = bytes(output)
    auth = _ghash(h, aad, ciphertext)
    tag_mask = encrypt_block(j0, key)
    tag = bytes(a ^ b for a, b in zip(auth, tag_mask))
    return nonce, ciphertext, tag


def gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Authenticate then decrypt AES-128-GCM data; reject invalid tags."""
    if len(key) != AES128_KEY_SIZE:
        raise ValueError("AES-128 keys must contain exactly 16 bytes")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError("GCM nonce must contain exactly 12 bytes")
    if len(tag) != GCM_TAG_SIZE:
        raise ValueError("GCM tag must contain exactly 16 bytes")
    _validate_gcm_payload_length(len(ciphertext))
    h = encrypt_block(bytes(BLOCK_SIZE), key)
    j0 = nonce + b"\0\0\0\1"
    auth = _ghash(h, aad, ciphertext)
    expected = bytes(a ^ b for a, b in zip(auth, encrypt_block(j0, key)))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AES-GCM authentication failed")
    counter = j0
    output = bytearray()
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        counter = _inc32(counter)
        stream = encrypt_block(counter, key)
        chunk = ciphertext[offset:offset + BLOCK_SIZE]
        output.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(output)

