# Beginner algorithm explanation

## AES-128

AES-128 turns one 16-byte block into another 16-byte block using a 16-byte key. Key expansion derives eleven 16-byte round keys. Encryption begins with AddRoundKey, then performs nine rounds of SubBytes (replace each byte through a lookup table), ShiftRows (rotate state rows), MixColumns (mix the four bytes in each column using arithmetic in GF(2^8)), and AddRoundKey. The final round leaves out MixColumns. Decryption applies the inverse row shift, inverse substitution, round-key XOR, and inverse column mixing in reverse order.

In **Cryptography Lab → AES-128**, one teaching block and key expose the round states and 44 expanded key words. Transaction records use GCM. Its counter mode encrypts counters and XORs the results with the data. GHASH authenticates ciphertext and optional associated data. The receiver checks the tag before releasing plaintext. The 12-byte nonce must be unique for a given AES key. ReliefShield generates a new AES key and nonce for each record. Both GCM directions limit the payload to (2³² − 2) 16-byte blocks.

## RSA

RSA begins by selecting two large probable primes `p` and `q`, then calculates `n = p*q` and `phi = (p-1)*(q-1)`. It chooses public exponent `e = 65537` and computes private exponent `d`, the modular inverse of `e` modulo `phi`. Public information is `(n,e)` and the private exponent is `d` (with `p` and `q` retained by the key holder).

The extended Euclidean algorithm finds modular inverses. Square-and-multiply computes `base^exponent mod modulus`. Miller-Rabin repeatedly tests whether a random base witnesses that a candidate is composite. A passing candidate is a probable prime, not a mathematical proof of primality.

Textbook RSA does not safely encrypt arbitrary messages. RSA-OAEP first pads a short message with SHA-256 and MGF1, then applies the RSA public operation; this project uses OAEP only to encrypt the 16-byte AES key. RSA-PSS hashes the signed package, adds a random salt and encodes it with MGF1 before applying the private RSA operation. Verification re-creates and checks the encoded message using the trusted public key.

In **Cryptography Lab → RSA**, apply the public exponent to an integer message and its private inverse to the resulting ciphertext. The default example uses p = 61, q = 53 and e = 17. It encrypts 65 to 2790 and recovers 65. A second valid example uses p = 5, q = 11 and e = 9. Here n = 55, φ(n) = 40 and 9 × 9 = 81 ≡ 1 (mod 40), so d = 9. The keys have different intended roles even when their teaching exponents coincide. A public exponent equal to the private exponent exposes the decryption operation. Operational envelopes use independently generated RSA-2048 identities with randomized OAEP and PSS.

## Hybrid package

AES encrypts the beneficiary JSON. OAEP wraps its AES key for the centre. The issuer signature authenticates the signed fields under the configured issuer key and detects edits. The displayed SHA-256 digest helps compare envelopes. After verifying and reviewing the record, the centre operator must explicitly approve or reject the simulated payment. SQLite's unique primary key stops a second approval with the same transaction ID.

### Reading the two integrity checks

The signed bytes are deterministic UTF-8 JSON with sorted keys and compact separators. Public metadata includes the version, issuer and recipient IDs, transaction ID and timestamp. The downloaded JSON includes this metadata, the wrapped AES key, nonce, encrypted record, tag and signature. The signature covers every field except itself. This lets a receiver verify the same bytes after JSON export and import even when the file's indentation changes.

GCM uses a 128-bit tag. GHASH combines padded blocks of associated data and ciphertext, then incorporates their bit lengths. AES encrypts a nonce-derived counter block to mask the GHASH result. This package supplies empty associated data. PSS binds the outer headers. The diagnostic can therefore report a failed signature and a valid GCM tag when only a signature changes. Changing ciphertext while retaining the signature and tag affects both checks.

### Why the amount control uses the original envelope

Encrypting the same record again produces fresh cryptographic material. A different envelope usually has a different nonce, ciphertext, tag and wrapped key even when the amount matches. The unchanged-amount control verifies the exact issued package. A changed amount uses the recipient public key to create a replacement envelope and retains the exact issuer signature. The issuer signing key is unnecessary for the substitution.

### What a valid replay proves

An exact replay can still have a valid signature and a valid encrypted record. Freshness in this application comes from whether a transaction ID has already been approved. SQLite checks the ID after signature and recipient verification. Its unique key also decides simultaneous attempts atomically.

## What is handwritten and what is provided by Python

The AES transformations, key schedule, GCM counter mode and GHASH, RSA arithmetic/key generation, OAEP encoding, PSS encoding, and package workflows are project code. `hashlib` provides the SHA-256 primitive, `secrets` provides operating-system-backed random values, `json` and `base64` encode records, and SQLite/Streamlit/Matplotlib provide storage, UI, and plotting. No third-party encryption function is used for package confidentiality or signatures.

## Security limits to explain in a viva

Python's big integers and byte-level operations are not constant-time. This code does not implement RSA blinding, hardened memory handling, key rotation, certificate validation, persistent protected private-key storage, or audited key distribution. The demo keys are generated in memory and change when the app restarts. SQLite is a local teaching ledger, not a financial settlement system. Use a reviewed cryptographic library and a proper key-management service for any real deployment.

