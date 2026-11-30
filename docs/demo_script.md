# Classroom demonstration script

1. Open the Dashboard and describe AES-GCM, RSA-OAEP, RSA-PSS, the issuer/centre key separation, and the two SDGs.
2. In Relief Organization, retain the synthetic sample data and Rs. 5,000 value. Create a package, inspect the plaintext record, ciphertext, encrypted AES key, hash, and signature, then download the JSON.
3. In Distribution Centre, verify/process the package. Show the stage-by-stage checks and decrypted record. Reprocess it to demonstrate the SQLite replay rejection.
4. In Attack Simulation, run the five attacks. Explain the wrong recipient key, changed Rs. 50,000 record with the old signature, attacker's signature, replay attempt, and ciphertext bit flip.
5. In Transaction History, show that only IDs, timestamps, statuses, and short reasons are stored.
6. In Performance Analysis, measure the operations on the demo machine. Mention that results depend on the machine and are not security benchmarks.
7. Close with the limitations: pure Python is not constant-time, keys are in memory, and no real payment occurs.

