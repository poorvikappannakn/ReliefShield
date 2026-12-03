# Architecture and trust model

## Sender

The organization form owns a draft until successful issuance. A successful submission stores the record and package together and reruns into the issued view. Ordinary reruns display that same package. **New transaction** discards it and creates fresh draft identifiers. `services/issuer.py` calls `crypto/hybrid.py` to validate the nine record fields. IDs and descriptive fields require printable text, the timestamp requires an ISO date and time with an offset (UTC by default), and relief uses positive whole rupees within the UI's exact integer range. The record centre must match the envelope recipient. The encrypted record is limited to 1,000,000 bytes and imported JSON to 2,000,000 bytes.

For each record the builder draws a fresh 128-bit AES key and a 96-bit nonce. AES-GCM encrypts the canonical UTF-8 beneficiary record and produces a 128-bit authentication tag. RSA-OAEP with SHA-256 wraps the AES key using the recipient public key. These operations provide confidentiality for the record and session key. A separate RSA-PSS signing operation authenticates the issuing key holder and binds the envelope fields together.

The signed UTF-8 JSON has sorted keys and compact separators. Its visible metadata fields are `version`, `issuer_id`, `recipient_id`, `transaction_id` and `timestamp`. Its binary fields are `nonce`, `ciphertext`, `tag` and `encrypted_aes_key`, represented in base64. The issuer signs all nine fields, then adds `signature` to the export. GCM uses empty associated data. The outer metadata is covered by PSS. A signature authenticates an instruction from the issuer. The centre operator separately authorizes the simulated payment.

## Receiver

| Stage | Decision or evidence |
|---|---|
| Package parsing | Read UTF-8 JSON or accept an already parsed mapping. Reject ambiguous repeated JSON fields. |
| Package structure | Check exact fields, version, field types, encodings, nonce and tag sizes. |
| Trusted issuer | Compare the issuer ID with the configured organization. |
| RSA-PSS signature | Verify the canonical signed fields with the independently configured issuer public key. |
| Recipient identity | Compare the signed recipient with this centre. |
| Replay check | Look for a previous approval of the authenticated transaction ID. A duplicate stops here. |
| RSA-OAEP key recovery | Use the centre private key to recover the 16-byte AES key. |
| AES-GCM authentication | Compare the recomputed tag before releasing plaintext. |
| Beneficiary record | Validate the decoded record and compare its centre, transaction ID and timestamp with the signed envelope. |
| Payment decision | After a successful review, wait for an explicit operator action. Revalidate the submitted package, then log rejection or atomically attempt one simulated approval. |

A failed check carries its own reason. Subsequent stages show **Not reached**. A validation failure returns no beneficiary record. Successful first-stage verification logs a `verified` attempt. The session binds that review to the input source and the SHA-256 digest of the exact UTF-8 JSON, including the signature. A changed input clears the review. Each decision rechecks the package and current replay state and logs its outcome once. An invalid binary upload disables processing until replaced or removed.

Both payment service entry points require an explicit Boolean `approve` argument. The interactive receiver also requires a matching verified review. If the database directory cannot be created or SQLite cannot complete a ledger operation, the receiver clears the pending decision and reports a database error. History reports an error if the ledger is unavailable.

## Persistent and temporary state

- The normal database is `data/reliefshield.sqlite3` relative to the project. An unchanged replay can have a valid signature, ciphertext and tag. The signed ID supplies a stable identifier. SQLite enforces its uniqueness as the approval table's primary key. An immediate write transaction inserts the approval if the ID is new and logs the attempt in the same commit. This covers simultaneous submissions even when both earlier lookups found no approval.
- An operator rejection does not consume an ID. A later valid approval can still succeed. The history stores only a transaction ID, time, status and short reason, plus an attempt sequence number. IDs from unverified input are omitted from new log entries.
- The interactive replay exercise owns a temporary directory, SQLite file and fixed package. The approved amount comes from the record returned by a successful approval. The approved count comes from its ledger. Reset replaces only this exercise. Quick runs create and clean up their own temporary directories. A replaced baseline closes the previous interactive store. Normal session disposal releases the temporary directory; an abrupt OS or process termination may leave a temporary file.
- Each attack result is associated with the selected baseline signature and submitted controls. Other sections and quick runs cannot advance the interactive replay counter. The benchmark displays the measured repetition count from its completed rows. The table, logarithmic plot and three downloads share that run until the operator requests another measurement.
- The server resource cache holds separate, shared RSA-2048 issuer and centre identities in memory. Restarting the server or clearing that cache regenerates the identities on next use. Previously exported packages may fail verification under the new issuer key or decryption under the new centre key. SQLite history survives independently. Browser sessions hold their own packages and exercise state.

## Educational AES lab isolation

The Cryptography Lab takes its block and teaching key from its own widgets. It calls the handwritten block functions with an optional trace list. Each executed transformation records immutable input and output bytes, which the page lays out using state index `4 × column + row`. The selector numbers rounds in execution order. Encryption applies keys K0 through K10 and decryption applies K10 through K0. Only the nine middle rounds include column mixing.

The key schedule view reads all 44 words from `expand_key()`. Optional snapshots capture the rotation, S-box substitution and round-constant XOR as they happen. The lab keeps results in its own session-state fields. It has no transaction-store or issuer/recipient key dependency. Transaction packages use the AES-GCM workflow, which calls the block cipher with tracing disabled.

The round and expanded-key regression values come from the original [FIPS 197, Appendix C.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf).

## Educational RSA lab isolation

The Cryptography Lab selector runs one teaching page at a time. The RSA page accepts student-supplied primes and uses the existing primality, Euclidean GCD, modular inverse and square-and-multiply functions in `crypto/rsa.py`. Its small prime bound keeps the substituted equations readable. The page stores a separate teaching-key object and input-bound results in RSA lab session fields. Only a ciphertext generated for the current message receives a round-trip comparison.

The teaching page has no dependency on the transaction ledger, issuer identities, recipient keys or operational key generator. The transaction protocol retains its minimum 2048-bit RSA key size and uses randomized OAEP and PSS encodings. Textbook RSA in the lab illustrates the modular arithmetic without those encodings.

## Threat model

The demonstrations model someone possessing an exported synthetic package who selects an unrelated decryption key, substitutes a newly encrypted amount, signs with an untrusted key, replays a valid package or changes ciphertext. The signing exercise gives the teacher a trusted control. The independent GCM check uses the legitimate recipient key as a teaching diagnostic. Normal processing enforces signature verification before any private decryption operation.

Endpoint compromise, administrator changes to SQLite, stolen private keys, denial of service, real beneficiary identity verification and bank settlement are outside the classroom model. No service contacts a payment network.

## Module map

| Module | Responsibility |
|---|---|
| `app.py`, `attack_page.py`, `aes_lab.py`, `rsa_lab.py` | Seven native Streamlit pages, session lifecycle, attack controls and isolated AES and RSA teaching exercises |
| `services/issuer.py`, `services/receiver.py` | Issue packages, verify deliveries and record simulated decisions |
| `services/attack_simulator.py` | Teaching controls, actual primitive calls, isolated replay and quick presets |
| `crypto/hybrid.py` | Record and envelope validation, canonicalization, composition and key wrapping |
| `crypto/aes.py`, `crypto/rsa.py`, `crypto/signature.py` | Handwritten primitives and signing wrappers |
| `database/db.py` | SQLite uniqueness, transactions, connection lifetime and attempt history |
| `benchmark.py` | Local measurements, graph and exports |

