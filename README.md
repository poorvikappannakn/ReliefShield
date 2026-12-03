# ReliefShield

**Secure Disaster Relief Fund Distribution System Using AES and RSA**  
Cryptography – Alternate Assessment Tool (AAT)

ReliefShield demonstrates how a relief organization sends an encrypted beneficiary record and a signed payment instruction to a distribution centre. The centre must detect altered instructions and prevent repeated approval of the same transaction. All beneficiary information must be synthetic. Approvals represent decisions in a local SQLite database. No funds move.

The project relates to **SDG 1 – No Poverty** through targeted relief distribution and **SDG 16 – Peace, Justice and Strong Institutions** through traceable decisions. Its measured outcomes are software checks and local timings.

## Run on Windows

For a fresh checkout, install 64-bit Python 3.10 with its Windows launcher. Open PowerShell in the project directory and run these commands in order. Open the local URL printed by Streamlit. Press Ctrl+C in the terminal to stop the server.

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

With an existing configured `.venv`, launch directly from the project directory.

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The tested Windows environment uses Python 3.10.0. The three direct pins in `requirements.txt` match the installed Streamlit 1.65.0, Matplotlib 3.10.9 and pytest 8.3.5. All three declare support for Python 3.10, and `pip check` found no broken requirements. Transitive dependencies are resolved at installation, so a fresh install can select different versions. The final regression run used the existing environment.

## Objectives and architecture

ReliefShield aims to keep beneficiary details confidential in transit, authenticate the issuing organization, detect changes to its instructions and record at most one approval per transaction ID. The Streamlit pages call issuance and receiver services. The services compose the handwritten primitives in `crypto/`. The receiver uses `database/db.py` for durable decisions. The teaching labs and timed benchmarks run independently of the payment ledger.

## Seven sidebar entries

1. **Dashboard** explains the security properties, project objectives and SDGs.
2. **Relief Organization** starts a draft with fresh identifiers and a timezone-bearing timestamp. UTC is the default and other valid offsets are accepted. Issuing once replaces the form with a confirmation, preview and JSON download. **New transaction** clears that issued record and package from the session and opens a fresh draft.
3. **Distribution Centre** accepts a JSON upload or pasted package. An uploaded file takes priority. Select **Verify and decrypt package**, review the authenticated beneficiary details and relief amount, then choose **Approve payment** or **Reject payment**. Verification alone leaves payment pending. A previously approved ID stops processing before decryption.
4. **Attack Simulation** uses the latest issued record or a session-local synthetic example. Select recipients, change the amount, select signers, repeat a submission or flip a ciphertext bit. Each exercise has a legitimate control. **Run all five attack demonstrations** executes the five presets against the same baseline using a separate rehearsal ledger.
5. **Transaction History** shows up to 500 recent approvals and 500 attempts. Older histories can contain rehearsal rows from earlier releases. Current exercises write only to temporary SQLite files.
6. **Performance Analysis** displays the completed repetition count, measured table, logarithmic chart and CSV, JSON and PNG downloads. A change to the selector prompts a new measurement and leaves the completed run available.
7. **Cryptography Lab** offers an **AES-128** and an **RSA** selector. AES-128 walks through one block and its key schedule. RSA lets students choose two small primes and an exponent, derive a teaching key pair and apply it to integer messages.

### Try the RSA lab

Select **RSA → Load example → Generate keys**. With p = 61, q = 53 and e = 17, check that n = 3233, φ(n) = 3120 and d = 2753. Select **Encrypt message** for M = 65, then **Decrypt message** for C = 2790. Change the source to **Manual ciphertext** to decrypt a different integer. Editing a key parameter clears the generated key and dependent results.

Teaching primes range from 2 through 1000. Messages and ciphertexts must be integers from 0 through n − 1. The exercise displays its private exponent and demonstrates deterministic textbook RSA. Transaction packages use independently generated RSA-2048 keys with OAEP for wrapping AES keys and PSS for signatures.

For an equal-exponent example, generate keys with p = 5, q = 11 and e = 9. The lab gives n = 55, φ(n) = 40 and d = 9 because 9 × 9 ≡ 1 (mod 40). The public and private keys have different intended roles. Here the public exponent reveals the private exponent, making the example unsuitable for secure use.

### Try the AES lab

Select **Encrypt and visualize** and use **Execution round** to compare the input and output matrices for rounds 0–10. Read bytes down the columns. In **AES-128 key expansion**, compare the 11 round keys and select a word from w[4] to w[43] to inspect its derivation. Select **Decrypt and visualize** to recover the generated block, or choose **Enter ciphertext in hex** to decrypt a separate 16-byte block. The page compares recovered bytes with the supplied plaintext and shows UTF-8 when decoding succeeds.

Use only educational examples in this page because its key schedule and internal states are visible. ReliefShield transactions continue to encrypt and authenticate beneficiary records with AES-GCM using fresh backend keys.

## Cryptographic implementation

Each package uses a new 128-bit AES key and 96-bit GCM nonce. AES-GCM encrypts the canonical record and generates a 128-bit authentication tag. RSA-OAEP wraps the AES key for the configured centre. RSA-PSS signs the canonical envelope, including routing fields, ciphertext, wrapped key, nonce and tag. Base64 encodes binary fields for JSON. The displayed SHA-256 digest covers the signed fields and can be used to compare envelopes.

The AES rounds, inverse rounds, key expansion, counter mode and GHASH are handwritten. The RSA mathematics, prime generation, modular exponentiation, OAEP, MGF1 and PSS encoding and verification are also project code. The application uses Python's `hashlib` for SHA-256, `secrets` for randomness, `hmac.compare_digest` for the GCM tag comparison and SQLite for replay protection. Streamlit provides the UI and Matplotlib draws the measurement graph. A Windows-only test uses CNG as an independent reference.

### From export to decision

The JSON exposes the version, issuer and recipient IDs, transaction ID and timestamp alongside the nonce, ciphertext, authentication tag, wrapped AES key and issuer signature. The centre validates the envelope and verifies the issuer signature with its configured public key. It checks the recipient and the ledger, unwraps the session key, authenticates the ciphertext, then validates the recovered beneficiary fields and their agreement with the envelope.

Successful verification produces a review bound to the submitted JSON and logs a `verified` attempt. Payment remains pending until the operator explicitly approves or rejects. The receiver rechecks the package, including current replay state. Rejection leaves the ID eligible for later approval. On approval, SQLite commits the unique ID and its audit entry together. Replaying a valid signed package can still pass cryptographic checks. The ledger prevents a second approval, including simultaneous submissions.

## Testing and measurements

```powershell
.\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider
.\.venv\Scripts\python.exe -B -m pytest tests/test_ui.py -v -p no:cacheprovider
.\.venv\Scripts\python.exe benchmark.py --repetitions 5
```

The full suite covers the original AES and GCM known-answer vectors, AES round traces and key expansion, RSA arithmetic and padding, hybrid round trips, all five attack exercises, independent signature/tag outcomes, signed centre mismatches, concurrent approvals, validation, stale results, exports and navigation. On Windows the independent reference test verifies a handwritten PSS signature and supplies an OAEP ciphertext for the handwritten decoder. AppTest uses temporary databases and exercises the seven pages. The manual guide covers browser downloads and screenshot capture.

**Final Windows regression run, 3 December 2026.** Python 3.10.0 and pytest 8.3.5 collected 97 tests. All 97 passed in 53.78 seconds, with 0 failures, 0 skips, 0 pytest warnings and exit code 0. The run retained all 83 previous scenarios. Added coverage includes unavailable ledgers before and after review, explicit Boolean decisions, the equal-exponent RSA example and primitive input boundaries. The issuance and benchmark regressions also check what stays on screen after a rerun. Tests used isolated ledgers. The operational database's SHA-256 matched before and after the run.

The command-line benchmark creates a new directory beneath `results/` for each run. Supplying `--output-dir` explicitly selects a destination for `benchmark.csv`, `benchmark.json` and `benchmark.png`. Each row reports sample count, mean, minimum and maximum in milliseconds. RSA-2048 key generation has one sample. The UI keeps its own export bytes in session memory.

One local five-repetition run on 30 November 2026 measured mean AES-GCM encryption/decryption times of 15.689/15.492 ms on 1,104 bytes, OAEP wrapping/unwrapping times of 0.160/26.919 ms on 16 bytes and PSS signing/verification times of 28.940/0.335 ms. The single RSA-2048 key generation took 1,264.319 ms. These observations depend on the machine, process load and sampled RSA primes.

## Trust and limitations

The classroom scenario assumes trusted application code and configured issuer and centre public keys. An observer can see the outer transaction ID, timestamp and routing identities. RSA keys live in the Streamlit resource cache. A server restart or resource-cache clear regenerates them. Earlier downloads may therefore fail signature verification or key recovery. The SQLite history persists independently. Different users of the same running app share the demo key identities. The interface has no role authentication and is intended for a supervised synthetic-data demonstration.

The pure-Python primitives have timing side channels and omit RSA blinding. The system has no protected long-term key store, revocation, independent ledger, time-based expiry or external verification of beneficiary eligibility. Replay protection applies to already approved transaction IDs in one database. Someone with filesystem access can alter that database. A valid signature attributes signed bytes to a key holder and cannot establish whether a relief claim is true.

## Project layout

```text
app.py             Streamlit entry point and transaction, history and performance pages
attack_page.py     Interactive exercises and quick demonstration
aes_lab.py         Single-block AES and key expansion views
rsa_lab.py         Textbook RSA integer exercises
benchmark.py       Measurement and CSV, JSON and PNG export
crypto/            AES, GCM, RSA, signature and envelope implementation
services/          Issuance, receiver decisions and isolated simulation services
database/          SQLite store, schema and atomic approvals
tests/             Primitive, workflow, interoperability, benchmark and UI tests
docs/              Architecture, algorithm notes, demonstration and viva guides
data/              Local transaction ledger, created on use
results/           Local command-line benchmark outputs, created on use
requirements.txt   Pinned direct dependencies
.gitignore         Publication exclusions
```

See the [architecture and threat model](docs/architecture.md), [algorithm notes](docs/algorithm_explanation.md), [demonstration and browser walkthrough](docs/demo_script.md) and [viva questions](docs/viva_questions.md).

