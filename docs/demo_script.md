# Manual demonstration and screenshot guide

Use synthetic records and keep the same Streamlit server running throughout. The examples below give expected behavior for comparison. Capture your own screen only after observing the corresponding result.

## Rehearsal setup

For a browser walkthrough that leaves the project's existing ledger intact, use a temporary copy of the app sources with its own data directory. In PowerShell, start in the configured project directory and run the following. Open the local URL printed by Streamlit.

```powershell
$demoPython = (Resolve-Path .\.venv\Scripts\python.exe).Path
$demoDir = Join-Path ([IO.Path]::GetTempPath()) ("ReliefShield-demo-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $demoDir | Out-Null
Copy-Item -Path app.py,attack_page.py,aes_lab.py,rsa_lab.py,benchmark.py,crypto,services,database -Destination $demoDir -Recurse
Push-Location $demoDir
& $demoPython -B -m streamlit run app.py
```

After the walkthrough press Ctrl+C and run `Pop-Location` to return to the project. The rehearsal ledger stays in the temporary copy. For fresh installation instructions, see the [README](../README.md).

## Short presentation across seven sidebar entries

1. **Dashboard.** Introduce the risk of exposing beneficiary details, altering an instruction or paying the same instruction twice. Connect targeted relief to SDG 1 and auditable decisions to SDG 16. All amounts and identities in the demonstration are synthetic.
2. **Relief Organization.** Enter “Asha Example”, 7654 whole rupees and a timezone-bearing timestamp such as `2026-12-03T09:30:00+05:30`. Note the generated transaction ID. The form defaults to UTC.
3. **Issue and export.** Select **Encrypt and sign transaction**. The form and submit button disappear immediately. Check the success message, original details, ciphertext, wrapped AES key, digest and signature. Download the JSON. Its version, routing IDs, transaction ID and timestamp are visible alongside the nonce, encrypted beneficiary record, tag, wrapped AES key and digital signature. Read the key-lifetime notice. Visit Dashboard and return to the issued view. Compare the signature with the download.
4. **Distribution Centre.** Upload the JSON and select **Verify and decrypt package**. Point out the trusted issuer signature, recipient and replay checks, OAEP recovery, GCM authentication and validated fields. Check the amount of ₹7,654. The result is **VERIFIED** and payment is pending.
5. **Approval.** Select **Approve payment**. Check for **APPROVED** and the payment decision stage. This action records one simulated payment.
6. **Replay prevention.** On the same page select **Verify and decrypt package** again for the same JSON. Expect **DUPLICATE** and unreached decryption stages.
7. **Attack Simulation.** Match the displayed ID to the issued transaction. Run the valid and changed controls in one exercise from the table below, then select **Run all five attack demonstrations**. Read the outcome for each of the five checks. Replay exercises use temporary ledgers.
8. **Transaction History.** Find the ID in the approvals table once. In the attempts table, the three entries appear in reverse chronological order as duplicate, approved and verified. Running the attack exercises adds no entries here.
9. **Cryptography Lab → AES-128.** Select **Load example**, then **Encrypt and visualize**. Move **Execution round** from 1 to 10 and observe that the final round omits MixColumns. Open **AES-128 key expansion**, inspect a derived word, then **Decrypt and visualize** and check the recovered block.
10. **Cryptography Lab → RSA.** Select **Load example → Generate keys → Encrypt message → Decrypt message**. Show 65 → 2790 → 65. Then set p = 5, q = 11 and e = 9 and generate again. Check n = 55, φ(n) = 40 and d = 9. Set M = 2 and repeat the round trip (2 → 17 → 2). Explain why the equal-exponent example is insecure.
11. **Performance Analysis.** Set repetitions to 1 and select **Measure operations**. Change the selector to 2. The completed label stays at 1 and a notice explains how to measure again. Download CSV, JSON and PNG and compare the rows, sample counts, mean and range with the table and logarithmic millisecond chart. Now select **Measure operations**. The completed label changes to 2 and RSA key generation still has one sample.
12. **Automated evidence.** Show the dated Windows regression result in the [README](../README.md#testing-and-measurements). To reproduce it, run `.\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider` from the project directory in another terminal. Point to the concurrent approval and Windows CNG interoperability tests. Allow the suite to finish before quoting its own timing.

## Final manual checks

- **Fresh transaction and rejection.** Return to Relief Organization and select **New transaction**. Check for fresh IDs and the absence of the prior preview and download. Submit a timestamp without an offset and check that the draft stays editable. Restore a valid offset, change the beneficiary name and issue again. Check the new name and ID. Verify this package at Distribution Centre, then select **Reject payment**. The ID appears in the attempts table with a rejection and has no approved row.
- **Unreadable input.** At Distribution Centre remove any upload, paste a single opening brace and verify. Expect a parsing error with later stages unreached. A new valid input requires a new review.
- **Key lifetime.** In the temporary rehearsal directory only, stop and restart the Streamlit server. Upload the first exported JSON and verify again. The new issuer key fails the old signature before decryption. Open Transaction History and confirm the earlier approval persists.
- **Unavailable ledger.** For this check use a *new* temporary source copy from the setup above. Immediately after `Push-Location $demoDir` and before launching Streamlit, run `New-Item -ItemType File -Path .\data`. This occupies the expected directory name in the disposable copy. Issue a synthetic package and try to verify it. Expect a database error with no approval controls. Open Transaction History and check its database error. The two isolated AppTest cases also exercise a ledger becoming unavailable between review and approval.

## Five attack exercises and controls

| Exercise | Valid control | Changed input and evidence to inspect |
|---|---|---|
| Unauthorized access | Select **Authorized centre** and **Attempt decryption**. Confirm that OAEP and GCM pass and the synthetic record is recovered. | Select **Unrelated recipient** and run again. Inspect the OAEP error, the unreached GCM stage and the absence of a recovered record. |
| Amount substitution | Enter the exact original amount and select **Verify amount**. The untouched envelope verifies with its original signature. | Change Rs. 7,654 to Rs. 8,000, or choose any different valid amount. Run again. Compare the two displayed amounts, the retained-signature indicator and the actual PSS failure. The service encrypted a replacement record with the public key. The original ciphertext did not reveal the amount. |
| Forged request | Choose **Trusted relief organization** and **Sign and verify**. Inspect the generated signature and successful verification under the configured issuer. | Choose **Unauthorized attacker** and repeat. The signer changes while the trusted verifier stays fixed. Inspect the failing verification. |
| Replay | Choose **Reset replay exercise**, then **Submit the same package** once. Compare the first approval and total with the original amount. | Submit twice more. Inspect attempt numbers and reasons. Expect one approval and an unchanged total. Run the quick button, navigate away and return. Verify that the next click continues the same interactive history. Reset it and submit again to start a fresh rehearsal. |
| Ciphertext tampering | Select **Untouched control** and **Verify ciphertext**. Check the original/submitted byte and both passing checks. | Select **Flip one bit**, choose a byte and bit, and verify. Inspect both hex strings, the before/after byte, and the separate PSS and GCM results. Bit 0 is the least significant bit. The original GCM tag and PSS signature are retained. |

Finally choose **Run all five attack demonstrations**. Read each returned detail. Changing a section's inputs clears an earlier displayed result until the new choice is executed. Issuing a new package starts new exercises for its signed envelope.

## Suggested screenshots

| Filename | Capture |
|---|---|
| `01-dashboard.png` | Project objectives, security properties and SDGs |
| `02-issued-package.png` | Synthetic original amount and ID, ciphertext, wrapped key and signature |
| `03-centre-approved.png` | An approved simulated decision and its verification stages |
| `04-centre-duplicate.png` | Duplicate and unreached decryption stages for the same ID |
| `05-access-unauthorized.png` | Unrelated recipient, OAEP failure and GCM not reached |
| `06-amount-substitution.png` | Distinct amounts, retained signature and actual verification result |
| `07-untrusted-signer.png` | Selected signer, trusted verification identity and result |
| `08-isolated-replay.png` | Three attempts, one approval and total approved once |
| `09-ciphertext-bit.png` | Byte and bit indices, before/after bytes, separate PSS/GCM results |
| `10-quick-demonstrations.png` | Five preset outcomes and their backend details |
| `11-normal-history.png` | Normal ID, single approval and corresponding attempts |
| `12-performance.png` | Actual sample counts, millisecond measurements and graph |

