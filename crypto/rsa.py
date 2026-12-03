"""Readable RSA-2048 mathematics, OAEP encryption, and PSS signatures.

Big integer arithmetic, RSA key generation, OAEP, and PSS are implemented in
Python here. hashlib supplies SHA-256 and secrets supplies system randomness.
This implementation is for learning; Python big integers are not constant-time.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int = 65537

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True, repr=False)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)


def gcd(a: int, b: int) -> int:
    """Euclid's algorithm for the greatest common divisor."""
    while b:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) such that a*x + b*y == g == gcd(a, b)."""
    old_r, r, old_s, s, old_t, t = a, b, 1, 0, 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s, old_t


def modular_inverse(a: int, modulus: int) -> int:
    """Find x such that a*x == 1 (mod modulus), if it exists."""
    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % modulus


def modular_exponentiation(base: int, exponent: int, modulus: int) -> int:
    """Square-and-multiply modular exponentiation."""
    if modulus <= 0 or exponent < 0:
        raise ValueError("modulus must be positive and exponent non-negative")
    result = 1 % modulus
    base %= modulus
    while exponent:
        if exponent & 1:
            result = (result * base) % modulus
        base = (base * base) % modulus
        exponent >>= 1
    return result


def is_probable_prime(candidate: int, rounds: int = 40) -> bool:
    """Miller-Rabin probable-prime test with independently random bases."""
    if type(rounds) is not int or rounds < 1:
        raise ValueError("Miller-Rabin requires at least one round")
    if candidate < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False
    d = candidate - 1
    shifts = 0
    while d % 2 == 0:
        shifts += 1
        d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = modular_exponentiation(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(shifts - 1):
            x = (x * x) % candidate
            if x == candidate - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, e: int = 65537, rounds: int = 40) -> int:
    """Generate a probable prime with the top and low bits set."""
    if bits < 16:
        raise ValueError("prime size must be at least 16 bits")
    if type(e) is not int or e < 3 or e % 2 == 0:
        raise ValueError("public exponent must be an odd integer of at least 3")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if gcd(candidate - 1, e) == 1 and is_probable_prime(candidate, rounds):
            return candidate


def generate_keypair(bits: int = 2048, rounds: int = 40) -> tuple[RSAPublicKey, RSAPrivateKey]:
    """Generate an RSA key pair; ReliefShield uses the required 2048-bit size."""
    if bits < 2048 or bits % 2:
        raise ValueError("ReliefShield requires an even RSA key size of at least 2048 bits")
    e = 65537
    while True:
        p = generate_prime(bits // 2, e=e, rounds=rounds)
        q = generate_prime(bits // 2, e=e, rounds=rounds)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = modular_inverse(e, phi)
            private = RSAPrivateKey(n=n, e=e, d=d, p=p, q=q)
            return private.public_key, private


def _mgf1(seed: bytes, length: int) -> bytes:
    output = bytearray()
    for counter in range((length + 31) // 32):
        output.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
    return bytes(output[:length])


def oaep_encrypt(message: bytes, public_key: RSAPublicKey, label: bytes = b"") -> bytes:
    """RSAES-OAEP with SHA-256 and MGF1-SHA-256 (RFC 8017)."""
    k = public_key.size_bytes
    h_len = 32
    if len(message) > k - 2 * h_len - 2:
        raise ValueError("message too long for RSA-OAEP/SHA-256")
    l_hash = hashlib.sha256(label).digest()
    ps = bytes(k - len(message) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(h_len)
    db_mask = _mgf1(seed, k - h_len - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1(masked_db, h_len)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    encoded = b"\x00" + masked_seed + masked_db
    value = int.from_bytes(encoded, "big")
    if value >= public_key.n:
        raise ValueError("OAEP encoded message is outside the RSA modulus")
    encrypted = modular_exponentiation(value, public_key.e, public_key.n)
    return encrypted.to_bytes(k, "big")


def oaep_decrypt(ciphertext: bytes, private_key: RSAPrivateKey, label: bytes = b"") -> bytes:
    """Reverse OAEP encoding and reject malformed or wrong-key ciphertext."""
    k = private_key.size_bytes
    h_len = 32
    if len(ciphertext) != k:
        raise ValueError("invalid RSA-OAEP ciphertext length")
    value = int.from_bytes(ciphertext, "big")
    if value >= private_key.n:
        raise ValueError("invalid RSA-OAEP ciphertext")
    encoded = modular_exponentiation(value, private_key.d, private_key.n).to_bytes(k, "big")
    if encoded[0] != 0:
        raise ValueError("RSA-OAEP decoding failed")
    masked_seed = encoded[1:1 + h_len]
    masked_db = encoded[1 + h_len:]
    seed_mask = _mgf1(masked_db, h_len)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))
    db_mask = _mgf1(seed, k - h_len - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))
    l_hash = hashlib.sha256(label).digest()
    if db[:h_len] != l_hash:
        raise ValueError("RSA-OAEP decoding failed")
    # OAEP's padding is zeros followed by one; reject any other prefix.
    separator = -1
    for index, value in enumerate(db[h_len:], start=h_len):
        if value == 1:
            separator = index
            break
        if value != 0:
            raise ValueError("RSA-OAEP decoding failed")
    if separator < 0:
        raise ValueError("RSA-OAEP decoding failed")
    return db[separator + 1:]


def pss_sign(message: bytes, private_key: RSAPrivateKey, salt_length: int = 32) -> bytes:
    """RSASSA-PSS with SHA-256, MGF1-SHA-256 and a fresh salt."""
    h_len = 32
    em_bits = private_key.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if salt_length < 0 or em_len < h_len + salt_length + 2:
        raise ValueError("RSA key is too small for the requested PSS salt")
    message_hash = hashlib.sha256(message).digest()
    salt = secrets.token_bytes(salt_length)
    h = hashlib.sha256(bytes(8) + message_hash + salt).digest()
    db = bytes(em_len - h_len - salt_length - 2) + b"\x01" + salt
    mask = _mgf1(h, em_len - h_len - 1)
    masked_db = bytearray(a ^ b for a, b in zip(db, mask))
    unused_bits = 8 * em_len - em_bits
    masked_db[0] &= 0xFF >> unused_bits
    encoded = bytes(masked_db) + h + b"\xbc"
    signature_value = modular_exponentiation(int.from_bytes(encoded, "big"), private_key.d, private_key.n)
    return signature_value.to_bytes(private_key.size_bytes, "big")


def pss_verify(message: bytes, signature: bytes, public_key: RSAPublicKey, salt_length: int = 32) -> bool:
    """Verify an RSASSA-PSS SHA-256 signature; malformed inputs return False."""
    try:
        h_len = 32
        em_bits = public_key.n.bit_length() - 1
        em_len = (em_bits + 7) // 8
        if salt_length < 0 or len(signature) != public_key.size_bytes or em_len < h_len + salt_length + 2:
            return False
        sig_value = int.from_bytes(signature, "big")
        if sig_value >= public_key.n:
            return False
        encoded = modular_exponentiation(sig_value, public_key.e, public_key.n).to_bytes(em_len, "big")
        if encoded[-1] != 0xBC:
            return False
        masked_db = encoded[:em_len - h_len - 1]
        h = encoded[em_len - h_len - 1:-1]
        unused_bits = 8 * em_len - em_bits
        if masked_db[0] & (0xFF << (8 - unused_bits) & 0xFF):
            return False
        db_mask = _mgf1(h, em_len - h_len - 1)
        db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
        db[0] &= 0xFF >> unused_bits
        ps_length = em_len - h_len - salt_length - 2
        if bytes(db[:ps_length]) != bytes(ps_length) or db[ps_length] != 1:
            return False
        salt = bytes(db[-salt_length:]) if salt_length else b""
        expected = hashlib.sha256(bytes(8) + hashlib.sha256(message).digest() + salt).digest()
        return secrets.compare_digest(h, expected)
    except (ValueError, OverflowError):
        return False

