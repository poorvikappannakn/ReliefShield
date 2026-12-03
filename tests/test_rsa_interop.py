"""Independent Windows reference checks. Only a public key crosses into PowerShell."""
import base64
import json
import subprocess
import sys

import pytest

from crypto.rsa import is_probable_prime, oaep_decrypt, pss_sign, pss_verify


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CNG reference implementation")
def test_windows_cng_oaep_and_pss_sha256(keypairs):
    public, private = keypairs["issuer"]
    message = b"ReliefShield interoperability check"
    probe = bytes(range(16))

    def b64(value):
        return base64.b64encode(value).decode("ascii")

    payload = {"modulus": b64(public.n.to_bytes(public.size_bytes, "big")),
               "exponent": b64(public.e.to_bytes((public.e.bit_length() + 7) // 8, "big")),
               "message": b64(message), "probe": b64(probe), "signature": b64(pss_sign(message, private))}
    script = """
    $ErrorActionPreference = 'Stop'
    $sample = ConvertFrom-Json ([Console]::In.ReadToEnd())
    $parameters = New-Object Security.Cryptography.RSAParameters
    $parameters.Modulus = [Convert]::FromBase64String($sample.modulus)
    $parameters.Exponent = [Convert]::FromBase64String($sample.exponent)
    $rsa = [Security.Cryptography.RSACng]::new()
    try {
        $rsa.ImportParameters($parameters)
        $wrapped = $rsa.Encrypt([Convert]::FromBase64String($sample.probe),
            [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
        $ok = $rsa.VerifyData([Convert]::FromBase64String($sample.message),
            [Convert]::FromBase64String($sample.signature), [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pss)
        @{wrapped=[Convert]::ToBase64String($wrapped); verified=$ok} | ConvertTo-Json -Compress
    } finally { $rsa.Dispose() }
    """
    reference = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                               input=json.dumps(payload), capture_output=True, text=True, check=True, timeout=30)
    result = json.loads(reference.stdout)
    assert result["verified"] is True
    assert oaep_decrypt(base64.b64decode(result["wrapped"]), private) == probe


def test_invalid_crypto_parameters_and_private_key_representation(keypairs):
    with pytest.raises(ValueError, match="at least one"):
        is_probable_prime(41 * 43, rounds=0)
    public, private = keypairs["issuer"]
    assert not pss_verify(b"sample", bytes(public.size_bytes), public, salt_length=-1)
    assert all(str(value) not in repr(private) for value in (private.p, private.q, private.d))
