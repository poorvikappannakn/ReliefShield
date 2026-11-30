# Beginner algorithm explanation

## AES-128

AES-128 turns one 16-byte block into another 16-byte block using a 16-byte key. Key expansion derives eleven 16-byte round keys. Encryption begins with AddRoundKey, then performs nine rounds of SubBytes (replace each byte through a lookup table), ShiftRows (rotate state rows), MixColumns (mix the four bytes in each column using arithmetic in GF(2^8)), and AddRoundKey. The final round leaves out MixColumns. Decryption applies the inverse row shift, inverse substitution, round-key XOR, and inverse column mixing in reverse order.

ReliefShield encrypts longer JSON data with GCM. GCM combines counter mode (AES encrypts counters and the results are XORed with data) with GHASH authentication. The tag binds ciphertext and optional associated data. A receiver must verify the tag before it accepts plaintext. The 12-byte nonce must never repeat under the same AES key; the application generates a new AES key for every record and a fresh nonce.

## RSA

RSA begins by selecting two large probable primes `p` and `q`, then calculates `n = p*q` and `phi = (p-1)*(q-1)`. It chooses public exponent `e = 65537` and computes private exponent `d`, the modular inverse of `e` modulo `phi`. Public information is `(n,e)` and the private exponent is `d` (with `p` and `q` retained by the key holder).

The extended Euclidean algorithm finds modular inverses. Square-and-multiply computes `base^exponent mod modulus`. Miller-Rabin repeatedly tests whether a random base witnesses that a candidate is composite. A passing candidate is a probable prime, not a mathematical proof of primality.

Textbook RSA does not safely encrypt arbitrary messages. RSA-OAEP first pads a short message with SHA-256 and MGF1, then applies the RSA public operation; this project uses OAEP only to encrypt the 16-byte AES key. RSA-PSS hashes the signed package, adds a random salt and encodes it with MGF1 before applying the private RSA operation. Verification re-creates and checks the encoded message using the trusted public key.

## Hybrid package

AES is efficient for beneficiary JSON. RSA lets only the intended centre recover the random AES key. The issuer's signature proves that the package was authorized and detects edits. A SHA-256 digest is displayed for inspection, while the signature—not the displayed digest—is the sender authentication mechanism. SQLite's unique primary key stops a second approval with the same transaction ID.

## What is handwritten and what is provided by Python

The AES transformations, key schedule, GCM counter mode and GHASH, RSA arithmetic/key generation, OAEP encoding, PSS encoding, and package workflows are project code. `hashlib` provides the SHA-256 primitive, `secrets` provides operating-system-backed random values, `json` and `base64` encode records, and SQLite/Streamlit/Matplotlib provide storage, UI, and plotting. No third-party encryption function is used for package confidentiality or signatures.

## Security limits to explain in a viva

Python's big integers and byte-level operations are not constant-time. This code does not implement RSA blinding, hardened memory handling, key rotation, certificate validation, persistent protected private-key storage, or audited key distribution. The demo keys are generated in memory and change when the app restarts. SQLite is a local teaching ledger, not a financial settlement system. Use a reviewed cryptographic library and a proper key-management service for any real deployment.

