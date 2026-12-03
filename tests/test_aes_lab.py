"""Trace reference data from FIPS 197 (2001), Appendix C.1."""

import pytest

from aes_lab import HEX, TEXT, parse_block, state_rows
from crypto.aes import decrypt_block, encrypt_block, expand_key


KEY = bytes(range(16))
PLAIN = bytes.fromhex("00112233445566778899aabbccddeeff")
CIPHER = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


def test_column_major_state():
    assert [r.hex() for r in state_rows(PLAIN)] == ["004488cc", "115599dd", "2266aaee", "3377bbff"]


@pytest.mark.parametrize("function,start,finish,operations,first_states", [
    (encrypt_block, PLAIN, CIPHER, ["SubBytes", "ShiftRows", "MixColumns", "AddRoundKey"], [
        "00102030405060708090a0b0c0d0e0f0", "63cab7040953d051cd60e0e7ba70e18c",
        "6353e08c0960e104cd70b751bacad0e7", "5f72641557f5bc92f7be3b291db9f91a",
        "89d810e8855ace682d1843d8cb128fe4"]),
    (decrypt_block, CIPHER, PLAIN, ["InvShiftRows", "InvSubBytes", "AddRoundKey", "InvMixColumns"], [
        "7ad5fda789ef4e272bca100b3d9ff59f", "7a9f102789d5f50b2beffd9f3dca4ea7",
        "bd6e7c3df2b5779e0b61216e8b10b689", "e9f74eec023020f61bf2ccf2353c21c7",
        "54d990a16ba09ab596bbf40ea111702f"]),
])
def test_fips_round_trace(function, start, finish, operations, first_states):
    trace = []
    assert function(start, KEY, trace=trace) == function(start, KEY) == finish
    assert trace[0].before == start and trace[-1].after == finish
    assert [s.after.hex() for s in trace[:5]] == first_states
    assert all(a.after == b.before for a, b in zip(trace, trace[1:]))
    for number in range(11):
        expected = operations
        if number == 0:
            expected = ["AddRoundKey"]
        if number == 10:
            expected = [name for name in operations if "MixColumns" not in name]
        assert [s.operation for s in trace if s.round_number == number] == expected


def test_expanded_keys_and_first_core():
    cores = []
    schedule = expand_key(KEY, cores=cores)
    assert schedule == expand_key(KEY) and len(cores) == 10
    assert cores[0] == (bytes.fromhex("0d0e0f0c"), bytes.fromhex("d7ab76fe"), 1, bytes.fromhex("d6ab76fe"))
    assert [schedule[i:i+16].hex() for i in range(0, 176, 16)] == [
        KEY.hex(), "d6aa74fdd2af72fadaa678f1d6ab76fe", "b692cf0b643dbdf1be9bc5006830b3fe",
        "b6ff744ed2c2c9bf6c590cbf0469bf41", "47f7f7bc95353e03f96c32bcfd058dfd",
        "3caaa3e8a99f9deb50f3af57adf622aa", "5e390f7df7a69296a7553dc10aa31f6b",
        "14f9701ae35fe28c440adf4d4ea9c026", "47438735a41c65b9e016baf4aebf7ad2",
        "549932d1f08557681093ed9cbe2c974e", "13111d7fe3944a17f307a78b4d2b30c5",
    ]


@pytest.mark.parametrize("label,value,mode,reason", [
    ("Plaintext", "é" * 9, TEXT, "18 bytes"), ("Key", "a" * 15, TEXT, "15 bytes"),
    ("Ciphertext", "aa" * 17, HEX, "17 bytes"), ("Key", "xyz", HEX, "hex digits"),
    ("Plaintext", "0" * 31, HEX, "hex digits"),
])
def test_input_validation(label, value, mode, reason):
    with pytest.raises(ValueError, match=reason):
        parse_block(value, mode, label)
    assert parse_block("é" * 8, TEXT, "Plaintext") == "é".encode() * 8
    assert parse_block(KEY.hex(" "), HEX, "Key") == KEY
