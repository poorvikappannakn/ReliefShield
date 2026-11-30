# ReliefShield architecture

## Data flow

1. The relief organization builds a JSON record with a unique transaction ID.
2. It generates a fresh random 128-bit AES key and encrypts the canonical JSON with AES-128-GCM. GCM provides confidentiality and an authentication tag.
3. The centre's RSA-2048 public key wraps the AES key with RSA-OAEP and SHA-256.
4. The issuer signs the canonical package fields with RSA-PSS and SHA-256.
5. The centre checks the trusted issuer identity and signature before attempting decryption.
6. The centre unwraps the AES key, authenticates/decrypts the record, validates required fields, and checks the SQLite processed-ID table.
7. A valid new package can be approved or rejected in simulation. The processed table enforces a unique transaction ID; a separate attempts table records approved, rejected, and duplicate attempts.

## Trust and key separation

The issuer uses a signing key pair. The centre uses a separate encryption key pair. Public keys are conceptually distributed through a trusted out-of-band process; the demo uses fixed issuer and centre IDs with in-memory demo keys. Private keys and the plaintext AES key never appear in an exported transaction package.

## Local modules

- `crypto/aes.py`: AES-128 block operations and AES-GCM.
- `crypto/rsa.py`: RSA key generation, RSA-OAEP, RSA-PSS, and mathematical helpers.
- `crypto/hybrid.py`: JSON validation and signed hybrid package format.
- `services/`: issuer, receiver, and attack simulation workflows.
- `database/db.py`: SQLite processed-ID uniqueness and attempt history.
- `app.py`: six-page Streamlit classroom interface.
- `benchmark.py`: actual operation timing and plot generation.

All data should be synthetic. This project simulates payment decisions and does not connect to a bank or payment network.

