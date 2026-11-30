"""Measure the prototype's real cryptographic operation times.

Run `python benchmark.py` to write results/benchmark.csv, benchmark.json, and
benchmark.png. Default repetitions are deliberately small for a classroom demo.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import secrets
import time

from crypto.aes import gcm_decrypt, gcm_encrypt
from crypto.rsa import generate_keypair, oaep_decrypt, oaep_encrypt, pss_sign, pss_verify


def _timed(function, repetitions: int) -> tuple[float, object]:
    samples = []
    result = None
    for _ in range(repetitions):
        start = time.perf_counter()
        result = function()
        samples.append((time.perf_counter() - start) * 1000)
    return sum(samples) / len(samples), result


def measure(repetitions: int = 1) -> list[dict[str, float | str]]:
    if repetitions < 1:
        raise ValueError("repetitions must be at least one")
    key = secrets.token_bytes(16)
    plaintext = (b"Synthetic disaster relief beneficiary record; " * 24)
    aes_result: dict[str, bytes] = {}

    def encrypt_aes():
        nonce, ciphertext, tag = gcm_encrypt(key, plaintext)
        aes_result.update(nonce=nonce, ciphertext=ciphertext, tag=tag)
        return ciphertext

    aes_encrypt_ms, _ = _timed(encrypt_aes, repetitions)
    aes_decrypt_ms, recovered = _timed(
        lambda: gcm_decrypt(key, aes_result["nonce"], aes_result["ciphertext"], aes_result["tag"]), repetitions
    )
    if recovered != plaintext:
        raise RuntimeError("AES-GCM benchmark decryption did not recover its input")
    keygen_ms, pair = _timed(lambda: generate_keypair(2048), 1)
    public_key, private_key = pair
    sample_aes_key = secrets.token_bytes(16)
    rsa_encrypt_ms, wrapped = _timed(lambda: oaep_encrypt(sample_aes_key, public_key), repetitions)
    rsa_decrypt_ms, unwrapped = _timed(lambda: oaep_decrypt(wrapped, private_key), repetitions)
    if unwrapped != sample_aes_key:
        raise RuntimeError("RSA-OAEP benchmark did not recover the AES key")
    signed_bytes = b"ReliefShield timing sample"
    sign_ms, signature = _timed(lambda: pss_sign(signed_bytes, private_key), repetitions)
    verify_ms, verified = _timed(lambda: pss_verify(signed_bytes, signature, public_key), repetitions)
    if not verified:
        raise RuntimeError("RSA-PSS benchmark signature failed verification")

    return [
        {"operation": "AES-GCM encryption", "mean_milliseconds": aes_encrypt_ms},
        {"operation": "AES-GCM decryption", "mean_milliseconds": aes_decrypt_ms},
        {"operation": "RSA-2048 key generation", "mean_milliseconds": keygen_ms},
        {"operation": "RSA-OAEP key encryption", "mean_milliseconds": rsa_encrypt_ms},
        {"operation": "RSA-OAEP key decryption", "mean_milliseconds": rsa_decrypt_ms},
        {"operation": "RSA-PSS signature generation", "mean_milliseconds": sign_ms},
        {"operation": "RSA-PSS signature verification", "mean_milliseconds": verify_ms},
    ]


def save_results(results: list[dict[str, float | str]], output_dir: str | Path = "results") -> None:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    with (output_path / "benchmark.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["operation", "mean_milliseconds"])
        writer.writeheader()
        writer.writerows(results)
    (output_path / "benchmark.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    os.environ.setdefault("MPLCONFIGDIR", str(output_path / ".mplconfig"))
    import matplotlib.pyplot as plt

    labels = [str(row["operation"]) for row in results]
    values = [float(row["mean_milliseconds"]) for row in results]
    figure, axis = plt.subplots(figsize=(10, 5.5))
    bars = axis.barh(labels, values, color=["#147d75", "#27a599", "#f09b52", "#5b77bd", "#798cbe", "#9b6ab4", "#bc8acb"])
    axis.set_xlabel("Mean execution time (milliseconds)")
    axis.set_title("ReliefShield cryptographic operation timings")
    axis.grid(axis="x", alpha=0.25)
    axis.bar_label(bars, fmt="%.2f ms", padding=4, fontsize=8)
    figure.tight_layout()
    figure.savefig(output_path / "benchmark.png", dpi=160)
    plt.close(figure)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=1, help="repetitions per operation (key generation is measured once)")
    parser.add_argument("--output-dir", default="results")
    args = parser.parse_args()
    results = measure(args.repetitions)
    save_results(results, args.output_dir)
    for row in results:
        print(f"{row['operation']:<38} {row['mean_milliseconds']:>10.2f} ms")
    print(f"Saved CSV, JSON, and graph to {Path(args.output_dir).resolve()}")


if __name__ == "__main__":
    main()

