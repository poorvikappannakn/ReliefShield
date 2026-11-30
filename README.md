# ReliefShield

**Secure Disaster Relief Fund Distribution System Using AES and RSA**

ReliefShield is an educational hybrid-cryptography prototype for transferring synthetic beneficiary records and simulated payment authorizations between a relief organization and a distribution centre. It aligns its demonstration goals with SDG 1 (No Poverty) and SDG 16 (Peace, Justice and Strong Institutions). It does not move real money.

## Features

- Handwritten AES-128 encryption and decryption, AES-GCM counter mode and GHASH authentication.
- Handwritten RSA-2048 key generation, OAEP-SHA-256 key wrapping, and PSS-SHA-256 package signatures.
- Signed JSON transaction package with an encrypted beneficiary record and RSA-encrypted per-record AES key.
- Streamlit pages for overview, issuing, receiving, attacks, history, and timing analysis.
- SQLite unique-ID replay protection and a low-sensitivity attempt log.
- Five executable attack demonstrations and pytest coverage of core flows.
- Matplotlib timing graph generated from measurements on the local computer.

## Architecture

The organization encrypts a record with a fresh random AES-128 key using AES-GCM. The centre's RSA public key wraps the AES key with OAEP. The organization signs all security-relevant package fields with its separate RSA signing private key using PSS. The centre checks issuer identity and signature, unwraps the key, verifies the GCM tag, validates the record, checks SQLite for a previously approved transaction ID, and records the simulated decision.

See [docs/architecture.md](docs/architecture.md) for the data flow and [docs/algorithm_explanation.md](docs/algorithm_explanation.md) for beginner-friendly math notes.

## Implementation versus supporting libraries

The project code implements the AES S-box rounds, key schedule, inverse rounds, GCM mode and GHASH; RSA prime generation and modular arithmetic; OAEP and PSS encodings; and hybrid package handling. Python `hashlib` supplies SHA-256 and `secrets` supplies cryptographic randomness. No cryptographic package encryption or signing API is used. Streamlit, SQLite, Matplotlib, pytest, JSON, and Base64 provide application support.

## Requirements

- Python 3.10 or newer
- pip

Install the packages:

```powershell
python -m pip install -r requirements.txt
```

Run the UI:

```powershell
python -m streamlit run app.py
```

Run automated tests:

```powershell
python -m pytest -q
```

Measure performance and write CSV, JSON, and PNG files under `results/`:

```powershell
python benchmark.py
```

Use `python benchmark.py --repetitions 5` for more samples per operation. RSA key generation is measured once because it is comparatively slow.

## Attack demonstrations

Create a transaction in the Relief Organization page, then open Attack Simulation and run all five demonstrations. The page runs the actual OAEP, signature, SQLite replay, and package verification code. It demonstrates: an unrelated centre private key; an altered Rs. 5,000 to Rs. 50,000 record paired with the old signature; a package signed by an attacker's key; resubmission after one simulated approval; and a flipped ciphertext bit.

## Test results

Tests include FIPS 197 AES-128 block vectors, a NIST SP 800-38D AES-GCM vector, inverse/round-trip operations, RSA arithmetic and 2048-bit OAEP/PSS, hybrid decryption, malformed input, signature/tamper rejection, wrong recipient key, forged request rejection, duplicate handling, and all five attack demonstrations.

Executed on 2026-11-30 with Python 3.14.6: **16 passed in 6.97 seconds** using `python -m pytest -q`. Coverage includes FIPS 197 AES-128 and NIST AES-GCM known-answer tests, round trips, RSA arithmetic, 2048-bit OAEP/PSS, hybrid decryption, malformed inputs, wrong recipient key, tampering, forgery, replay prevention, and the five attack demonstrations. A Streamlit `AppTest` smoke run also completed with no application exceptions.

The default one-sample benchmark on this Windows environment measured:

| Operation | Time (ms) |
|---|---:|
| AES-GCM encryption | 8.88 |
| AES-GCM decryption | 8.88 |
| RSA-2048 key generation | 3385.44 |
| RSA-OAEP key encryption | 0.22 |
| RSA-OAEP key decryption | 23.23 |
| RSA-PSS signature generation | 23.47 |
| RSA-PSS signature verification | 0.28 |

These are actual single-run observations, not stable benchmarks. Re-run `python benchmark.py` to create local `results/benchmark.csv`, `results/benchmark.json`, and `results/benchmark.png` on your own computer.

## Known limitations and security notes

- Pure Python arithmetic and comparisons are not constant-time and are not appropriate for production private keys.
- The demo RSA private keys are held in memory and regenerated after an app restart; key distribution and persistence are simplified.
- The code does not include RSA blinding, certificate validation, hardened key storage, revocation, rate limiting, or production audit controls.
- SQLite is local and is not a payment ledger. All approvals are simulations, and all names/IDs must be synthetic.
- Timing figures are machine-dependent educational measurements, not comparative security benchmarks.

This project should only be used as a classroom prototype. Production use requires established cryptographic libraries, managed keys, a threat model, and an independent security review.

