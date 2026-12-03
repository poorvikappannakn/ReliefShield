# Viva questions and short answers

1. **Why combine AES and RSA?** AES encrypts larger records efficiently; RSA-OAEP protects only the small AES key for the intended centre.
2. **Why is AES-GCM used instead of AES alone?** GCM provides both confidentiality and an authentication tag, so accidental or malicious ciphertext changes are detected.
3. **What does the RSA signature prove?** A valid RSA-PSS signature shows that the package matches data signed by the holder of the trusted issuer private key. It does not prove the real-world truth of the beneficiary details.
4. **Why separate issuer and centre keys?** The issuer signs with its signing key; the centre decrypts with a different encryption key. Each role has a distinct purpose.
5. **Why not use textbook RSA?** Raw RSA is deterministic and malleable. OAEP and PSS add standardized randomized encodings for encryption and signatures.
6. **What are `p`, `q`, `n`, `e`, and `d`?** `p` and `q` are secret primes, `n=pq` is the modulus, `e` is the public exponent, and `d` is its private modular inverse modulo the totient.
7. **What does Miller-Rabin do?** It efficiently rejects composite numbers and gives strong probabilistic evidence that survivors are prime.
8. **What is a nonce?** A value used once with a key. Reusing a GCM nonce with the same key can expose information and break authentication.
9. **How is a replay detected?** After successful authentication, the receiver checks a unique transaction ID in SQLite. A second approval cannot insert the same primary key.
10. **Why verify the signature before decryption?** It rejects unauthenticated packages early and ensures the package fields have not been changed by an untrusted sender.
11. **What does SHA-256 do here?** It hashes signed data for RSA-PSS and gives a compact package fingerprint for display; the digest alone does not authenticate the sender.
12. **Why is this not production-ready?** Pure Python is not constant-time, key storage and distribution are simplified, and payments are only simulated. Production needs reviewed crypto, protected keys, operational controls, and independent security review.
13. **How does the wrong-key attack fail?** OAEP decoding with a private key unrelated to the wrapped AES key fails its padding/hash checks.
14. **How does tampering fail?** Package edits invalidate RSA-PSS; edits to ciphertext also invalidate the signature and AES-GCM tag.
15. **What is the project's SDG connection?** Secure, accountable relief processes support the aims of SDG 1 and SDG 16; the prototype demonstrates technical controls, not measured social impact.

16. **Why does the wrong recipient show GCM as unreached?** OAEP must recover a 16-byte AES key before the program can authenticate the encrypted record. A failure during key recovery cannot supply evidence about GCM.
17. **Why can the amount exercise operate without the issuer private key?** Anyone with the recipient public key can encrypt a new record for that recipient. Only the authorized signer can produce a signature that verifies under the trusted issuer key.
18. **Why can two integrity checks disagree?** They cover different inputs. A signature-only edit affects PSS while the original ciphertext and tag can still authenticate under GCM.
19. **What prevents two simultaneous approvals?** The receiver checks for an earlier approval, and SQLite enforces uniqueness again inside the final write transaction. The winning approval and its log entry commit together.
20. **What makes timing evidence reproducible?** Use the displayed sample counts, units, data size and exported observations. Exact timings vary. One RSA key-generation sample gives a single observation rather than a distribution.
21. **What independent evidence checks the RSA code?** A Windows test sends public parameters, a synthetic probe and a signature to CNG. CNG verifies the project's PSS signature and encrypts the probe under OAEP for the project's decoder. The application continues to use handwritten RSA.

