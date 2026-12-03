"""Time real cryptographic operations and export one run as CSV, JSON and PNG."""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime
from io import BytesIO, StringIO
from threading import Lock
from uuid import uuid4
from pathlib import Path
import secrets
import time

from crypto.aes import gcm_decrypt, gcm_encrypt
from crypto.rsa import generate_keypair, oaep_decrypt, oaep_encrypt, pss_sign, pss_verify


BENCHMARK_PLAINTEXT = b"Synthetic disaster relief beneficiary record; " * 24
_plot_lock = Lock()


def _timed(operation, function, repetitions):
    samples = []
    result = None
    for _ in range(repetitions):
        start = time.perf_counter()
        result = function()
        samples.append((time.perf_counter() - start) * 1000)
    return {"operation": operation, "samples": len(samples),
            "mean_milliseconds": sum(samples) / len(samples),
            "min_milliseconds": min(samples), "max_milliseconds": max(samples)}, result


def measure(repetitions: int = 1) -> list[dict]:
    if repetitions < 1:
        raise ValueError("repetitions must be at least one")
    key = secrets.token_bytes(16)
    plaintext = BENCHMARK_PLAINTEXT
    aes_result: dict[str, bytes] = {}

    def encrypt_aes():
        nonce, ciphertext, tag = gcm_encrypt(key, plaintext)
        aes_result.update(nonce=nonce, ciphertext=ciphertext, tag=tag)
        return ciphertext

    aes_encrypt, _ = _timed("AES-GCM encryption", encrypt_aes, repetitions)
    aes_decrypt, recovered = _timed(
        "AES-GCM decryption",
        lambda: gcm_decrypt(key, aes_result["nonce"], aes_result["ciphertext"], aes_result["tag"]), repetitions
    )
    if recovered != plaintext:
        raise RuntimeError("AES-GCM benchmark decryption did not recover its input")
    keygen, pair = _timed("RSA-2048 key generation", lambda: generate_keypair(2048), 1)
    public_key, private_key = pair
    sample_aes_key = secrets.token_bytes(16)
    rsa_encrypt, wrapped = _timed("RSA-OAEP key encryption", lambda: oaep_encrypt(sample_aes_key, public_key), repetitions)
    rsa_decrypt, unwrapped = _timed("RSA-OAEP key decryption", lambda: oaep_decrypt(wrapped, private_key), repetitions)
    if unwrapped != sample_aes_key:
        raise RuntimeError("RSA-OAEP benchmark did not recover the AES key")
    signed_bytes = b"ReliefShield timing sample"
    sign, signature = _timed("RSA-PSS signature generation", lambda: pss_sign(signed_bytes, private_key), repetitions)
    verify, verified = _timed("RSA-PSS signature verification", lambda: pss_verify(signed_bytes, signature, public_key), repetitions)
    if not verified:
        raise RuntimeError("RSA-PSS benchmark signature failed verification")

    return [aes_encrypt, aes_decrypt, keygen, rsa_encrypt, rsa_decrypt, sign, verify]


def export_results(rows):
    """Create downloads from this run only. The UI holds these bytes per session."""
    csv_buffer = StringIO(newline="")
    writer = csv.DictWriter(csv_buffer, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    png = BytesIO()
    with _plot_lock:
        from matplotlib.backends.backend_agg import FigureCanvasAgg
        from matplotlib.figure import Figure

        figure = Figure(figsize=(9, 4.5), layout="constrained")
        axis = figure.subplots()
        labels = [row["operation"] for row in rows]
        means = [row["mean_milliseconds"] for row in rows]
        axis.hlines(labels, [row["min_milliseconds"] for row in rows],
                    [row["max_milliseconds"] for row in rows], color="#14675e", label="Min to max")
        axis.scatter(means, labels, color="#14675e", label="Mean")
        axis.set_xscale("log")
        axis.invert_yaxis()
        axis.set_xlabel("Milliseconds (log scale)")
        axis.set_title("Measured cryptographic operation times")
        axis.grid(axis="x", alpha=0.25)
        axis.legend()
        FigureCanvasAgg(figure).print_png(png)
    return {"csv": csv_buffer.getvalue().encode("utf-8"),
            "json": json.dumps(rows, indent=2).encode("utf-8"), "png": png.getvalue()}


def save_results(results, output_dir=None) -> Path:
    if output_dir is None:
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:8]
        output_dir = Path("results") / run_id
    output_path = Path(output_dir)
    exports = export_results(results)
    output_path.mkdir(parents=True, exist_ok=True)
    for extension, content in exports.items():
        (output_path / f"benchmark.{extension}").write_bytes(content)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=1, help="repetitions per operation (key generation is measured once)")
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args()
    results = measure(args.repetitions)
    directory = save_results(results, args.output_dir)
    for row in results:
        print(f"{row['operation']:<30} n={row['samples']}  mean {row['mean_milliseconds']:.3f} ms  "
              f"min {row['min_milliseconds']:.3f}  max {row['max_milliseconds']:.3f}")
    print(f"Saved CSV, JSON, and graph to {directory.resolve()}")


if __name__ == "__main__":
    main()

