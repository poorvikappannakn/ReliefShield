from pathlib import Path
import json

import pytest
from streamlit.testing.v1 import AppTest

from database import db


@pytest.fixture
def app(tmp_path, monkeypatch):
    normal = tmp_path / "normal.sqlite3"
    monkeypatch.setattr(db, "NORMAL_DATABASE", normal)
    ui = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=90)
    ui.run()
    assert not ui.exception
    return ui, normal


def page(ui, name):
    ui.sidebar.radio[0].set_value(name).run()
    assert not ui.exception


def click(ui, label):
    next(button for button in ui.button if button.label == label).click().run()
    assert not ui.exception


def test_invalid_input_clears_approval_and_upload_cannot_fall_back(app):
    ui, normal = app
    page(ui, "Relief Organization")
    click(ui, "Encrypt and sign transaction")
    page(ui, "Distribution Centre")
    click(ui, "Verify and decrypt package")
    assert ui.session_state["last_result"]["status"] == "verified"
    click(ui, "Approve payment")
    assert ui.session_state["last_result"]["status"] == "approved"
    ui.file_uploader[0].set_value(("bad.json", bytes([255]), "application/json")).run()
    assert "last_result" not in ui.session_state and not ui.exception
    assert not any(b.label in {"Verify and decrypt package", "Approve payment", "Reject payment"} for b in ui.button)
    assert [row["status"] for row in db.TransactionStore(normal).history()] == ["approved", "verified"]
    ui.file_uploader[0].set_value(None).run()
    ui.text_area[0].set_value("{").run()
    assert "last_result" not in ui.session_state
    click(ui, "Verify and decrypt package")
    assert ui.session_state["last_result"]["status"] == "rejected"
    assert len(db.TransactionStore(normal).processed()) == 1


def test_draft_defaults_custom_ids_and_new_transaction(app):
    ui, _ = app
    page(ui, "Relief Organization")
    original_time = ui.text_input(key="draft_time").value
    ui.text_input(key="draft_tx").set_value("RS-ENTERED")
    ui.text_input(key="draft_ben").set_value("BEN-ENTERED")
    click(ui, "Encrypt and sign transaction")
    signed = ui.session_state["package"].copy()
    record = ui.session_state["record"]
    assert (record["transaction_id"], record["beneficiary_id"], record["timestamp"]) == (
        "RS-ENTERED", "BEN-ENTERED", original_time)
    assert ui.success and not ui.text_input
    assert not any(b.label == "Encrypt and sign transaction" for b in ui.button)
    assert len(ui.get("download_button")) == 1
    assert any(signed["ciphertext"] == item.value for item in ui.code)
    assert any("resource cache" in item.value and "SQLite" in item.value for item in ui.caption)
    ui.run()
    assert ui.success and ui.session_state["package"] == signed
    page(ui, "Dashboard")
    page(ui, "Relief Organization")
    assert ui.session_state["package"] == signed and not ui.text_input
    click(ui, "New transaction")
    assert ui.text_input(key="draft_tx").value != "RS-ENTERED"
    assert ui.text_input(key="draft_ben").value != "BEN-ENTERED"
    assert "package" not in ui.session_state and "record" not in ui.session_state
    assert not ui.get("download_button") and not ui.success
    labelled(ui.text_input, "Beneficiary name").set_value("Second Demo")
    click(ui, "Encrypt and sign transaction")
    assert ui.session_state["record"]["beneficiary_name"] == "Second Demo"
    assert ui.session_state["package"]["transaction_id"] == ui.session_state["record"]["transaction_id"]
    assert ui.session_state["package"]["signature"] != signed["signature"]


def test_timestamp_requires_zone_and_preserves_offset(app):
    ui, _ = app
    page(ui, "Relief Organization")
    timestamp = ui.text_input(key="draft_time")
    assert timestamp.value.endswith("+00:00") and "timezone required" in timestamp.label
    timestamp.set_value("2026-12-01T09:00:00")
    click(ui, "Encrypt and sign transaction")
    assert ui.error and "package" not in ui.session_state
    value = "2026-12-01T09:00:00+05:30"
    ui.text_input(key="draft_time").set_value(value)
    click(ui, "Encrypt and sign transaction")
    assert ui.session_state["package"]["timestamp"] == value
    assert ui.session_state["record"]["timestamp"] == value


def labelled(widgets, label):
    return next(widget for widget in widgets if widget.label == label)


@pytest.mark.parametrize("failure_after_review", [False, True], ids=["verify", "approve"])
def test_unavailable_database_directory_blocks_payment_and_history(app, monkeypatch, failure_after_review):
    ui, normal = app
    page(ui, "Relief Organization")
    click(ui, "Encrypt and sign transaction")
    page(ui, "Distribution Centre")
    if failure_after_review:
        click(ui, "Verify and decrypt package")
        assert ui.session_state["last_result"]["status"] == "verified"
    blocked = normal.parent / "file-instead-of-directory"
    blocked.write_text("temporary fixture")
    monkeypatch.setattr(db, "NORMAL_DATABASE", blocked / "ledger.sqlite3")
    click(ui, "Approve payment" if failure_after_review else "Verify and decrypt package")
    assert any("database" in item.value for item in ui.error)
    assert "last_result" not in ui.session_state
    assert not any(b.label in {"Approve payment", "Reject payment"} for b in ui.button)
    page(ui, "Transaction History")
    assert any("database" in item.value for item in ui.error) and not ui.dataframe
    if failure_after_review:
        store = db.TransactionStore(normal)
        assert not store.processed() and [row["status"] for row in store.history()] == ["verified"]
    else:
        assert not normal.exists()


def test_rsa_lab_accepts_equal_teaching_exponents(app):
    ui, _ = app
    page(ui, "Cryptography Lab")
    ui.radio(key="lab_algorithm").set_value("RSA").run()
    for field, value in (("p", 5), ("q", 11), ("e", 9)):
        ui.number_input(key=f"rsa_lab_{field}").set_value(value)
    click(ui, "Generate keys")
    key = ui.session_state["rsa_lab_key"]
    assert key.n == 55 and key.phi == 40 and key.e == key.d == 9
    assert any("e and d can be equal" in item.value for item in ui.markdown)
    ui.number_input(key="rsa_lab_message").set_value(2)
    click(ui, "Encrypt message")
    assert ui.session_state["rsa_lab_encrypted"] == 17
    click(ui, "Decrypt message")
    assert ui.session_state["rsa_lab_recovered"] == 2 and ui.success


def test_rsa_lab_generation_input_changes_and_manual_ciphertext(app):
    ui, normal = app
    page(ui, "Cryptography Lab")
    ui.radio(key="lab_algorithm").set_value("RSA").run()
    click(ui, "Generate keys")
    click(ui, "Encrypt message")
    assert ui.session_state["rsa_lab_encrypted"] == 2790
    click(ui, "Decrypt message")
    assert ui.session_state["rsa_lab_recovered"] == 65 and ui.success
    ui.number_input(key="rsa_lab_message").set_value(64).run()
    assert "rsa_lab_encrypted" not in ui.session_state and "rsa_lab_recovered" not in ui.session_state
    ui.radio(key="rsa_lab_source").set_value("Manual ciphertext").run()
    ui.number_input(key="rsa_lab_cipher").set_value(2790).run()
    click(ui, "Decrypt message")
    assert ui.session_state["rsa_lab_recovered"] == 65 and not ui.success
    ui.number_input(key="rsa_lab_cipher").set_value(3233).run()
    click(ui, "Decrypt message")
    assert ui.error and "rsa_lab_recovered" not in ui.session_state
    ui.number_input(key="rsa_lab_q").set_value(61).run()
    assert "rsa_lab_key" not in ui.session_state
    click(ui, "Generate keys")
    assert ui.error and not any(b.label == "Encrypt message" for b in ui.button)
    click(ui, "Load example")
    click(ui, "Generate keys")
    assert ui.number_input(key="rsa_lab_message").value == 65
    click(ui, "Encrypt message")
    ui.number_input(key="rsa_lab_e").set_value(7).run()
    assert "rsa_lab_encrypted" not in ui.session_state
    ui.radio(key="lab_algorithm").set_value("AES-128").run()
    click(ui, "Encrypt and visualize")
    assert ui.session_state["aes_lab_generated"] and not normal.exists()


def test_aes_reference_tables_match_backend(app):
    from crypto import aes

    ui, _ = app
    page(ui, "Cryptography Lab")
    tables = [table.value for table in ui.table]
    boxes = [table for table in tables if "Row" in table.columns]
    assert len(boxes) == 2
    digits = list("0123456789ABCDEF")
    for table, expected in zip(boxes, (aes.SBOX, aes.INV_SBOX)):
        assert list(table.columns) == ["Row", *digits]
        assert list(table["Row"]) == digits
        assert table[digits].to_numpy().flatten().tolist() == [f"{value:02X}" for value in expected]
    assert boxes[0].iloc[3]["C"] == "EB" and boxes[1].iloc[14]["B"] == "3C"

    matrices = next(section for section in ui.expander if section.label == "MixColumns and InvMixColumns Matrices")
    assert len(matrices.code) == 2
    for code, transform in zip(matrices.code, (aes._mix_columns, aes._inv_mix_columns)):
        # Applying the transform to the four unit columns reveals its coefficients.
        identity = [int(row == col) for col in range(4) for row in range(4)]
        transform(identity)
        expected_rows = [bytes(identity[row::4]).hex(" ").upper() for row in range(4)]
        assert code.value.splitlines() == expected_rows

    rcon = next(table for table in tables if "Rcon word (hex)" in table.columns)
    cores = []
    aes.expand_key(bytes(16), cores=cores)
    assert list(rcon["Round"]) == list(range(1, 11))
    assert list(rcon["Rcon word (hex)"]) == [f"{core.rcon:02X} 00 00 00" for core in cores]


def test_aes_lab_example_rounds_and_reset(app):
    ui, normal = app
    page(ui, "Cryptography Lab")
    click(ui, "Encrypt and visualize")
    assert ui.session_state["aes_lab_generated"].hex() == "29c3505f571420f6402299b31a02d73a"
    ui.slider(key="aes_lab_round").set_value(1).run()
    assert any("**MixColumns**" == item.value for item in ui.markdown)
    ui.slider(key="aes_lab_round").set_value(10).run()
    assert not any("**MixColumns**" == item.value for item in ui.markdown)
    ui.selectbox(key="aes_lab_word").set_value(5).run()
    assert any("w[5] =" in item.value for item in ui.code)
    click(ui, "Decrypt and visualize")
    assert any("match the original" in item.value for item in ui.success)
    assert any(item.value == "Two One Nine Two" for item in ui.text)
    ui.text_input(key="aes_lab_key").set_value("short").run()
    assert labelled(ui.button, "Encrypt and visualize").disabled
    assert not ui.success and "aes_lab_trace" not in ui.session_state
    click(ui, "Load example")
    assert ui.text_input(key="aes_lab_key").value == "Thats my Kung Fu"
    assert not ui.error and not normal.exists()


def test_aes_lab_external_ciphertext_and_hex_mode(app):
    ui, normal = app
    page(ui, "Cryptography Lab")
    ui.radio(key="aes_lab_mode").set_value("Hexadecimal").run()
    ui.text_input(key="aes_lab_plain").set_value("00" * 16)
    ui.text_input(key="aes_lab_key").set_value(bytes(range(16)).hex()).run()
    ui.radio(key="aes_lab_source").set_value("Enter ciphertext in hex").run()
    ui.text_input(key="aes_lab_cipher").set_value("69c4e0d86a7b0430d8cdb78070b4c55a").run()
    click(ui, "Decrypt and visualize")
    assert any(item.value == "00112233445566778899aabbccddeeff" for item in ui.code)
    assert any("differ" in item.value for item in ui.warning)
    ui.text_input(key="aes_lab_cipher").set_value("invalid").run()
    assert ui.error and labelled(ui.button, "Decrypt and visualize").disabled
    assert "aes_lab_trace" not in ui.session_state and not normal.exists()


def test_all_exercises_navigation_and_normal_history(app):
    ui, normal = app
    page(ui, "Attack Simulation")
    original = ui.session_state["example_package"][1].copy()
    click(ui, "Attempt decryption")
    evidence = ui.session_state["exercise_results"]
    assert evidence["access"]["value"]["gcm"] is True
    labelled(ui.radio, "Recipient key identity").set_value("Unrelated recipient").run()
    assert "access" not in ui.session_state["exercise_results"]
    click(ui, "Attempt decryption")
    assert ui.session_state["exercise_results"]["access"]["value"]["gcm"] is None
    click(ui, "Verify amount")
    assert ui.session_state["exercise_results"]["amount"]["value"]["verified"] is True
    labelled(ui.number_input, "Submitted relief amount (Rs.)").set_value(8372).run()
    click(ui, "Verify amount")
    assert ui.session_state["exercise_results"]["amount"]["value"]["verified"] is False
    click(ui, "Sign and verify")
    assert ui.session_state["exercise_results"]["signer"]["value"]["verified"] is True
    labelled(ui.radio, "Signing identity").set_value("Unauthorized attacker").run()
    click(ui, "Sign and verify")
    assert ui.session_state["exercise_results"]["signer"]["value"]["verified"] is False
    click(ui, "Submit the same package")
    click(ui, "Run all five attack demonstrations")
    assert all(row["rejected"] for row in ui.session_state["quick_results"])
    page(ui, "Dashboard")
    page(ui, "Attack Simulation")
    click(ui, "Submit the same package")
    exercise = ui.session_state["replay_exercise"]
    assert [row["status"] for row in exercise.store.history()] == ["duplicate", "approved"]
    click(ui, "Reset replay exercise")
    assert not ui.session_state["replay_exercise"].store.history()
    click(ui, "Verify ciphertext")
    assert ui.session_state["exercise_results"]["cipher"]["value"]["gcm"] is True
    labelled(ui.radio, "Ciphertext input").set_value("Flip one bit").run()
    labelled(ui.number_input, "Byte index (starts at 0)").set_value(4).run()
    labelled(ui.number_input, "Bit position (0 is least significant)").set_value(6).run()
    click(ui, "Verify ciphertext")
    cipher = ui.session_state["exercise_results"]["cipher"]["value"]
    assert cipher["pss"] is False and cipher["gcm"] is False
    assert cipher["before"] ^ cipher["after"] == 1 << 6
    assert ui.session_state["example_package"][1] == original
    assert not normal.exists()
    page(ui, "Relief Organization")
    click(ui, "Encrypt and sign transaction")
    package = ui.session_state["package"]
    page(ui, "Attack Simulation")
    assert not ui.session_state["exercise_results"] and "quick_results" not in ui.session_state
    page(ui, "Distribution Centre")
    ui.file_uploader[0].set_value(("issued.json", json.dumps(package).encode(), "application/json")).run()
    click(ui, "Verify and decrypt package")
    assert ui.session_state["last_result"]["record"] == ui.session_state["record"]
    assert not db.TransactionStore(normal).processed()
    click(ui, "Approve payment")
    click(ui, "Verify and decrypt package")
    assert ui.session_state["last_result"]["status"] == "duplicate"
    page(ui, "Transaction History")
    assert len(ui.dataframe[0].value) == 1 and len(ui.dataframe[1].value) == 3


def test_pending_review_edit_navigation_and_rejection(app):
    ui, normal = app
    page(ui, "Relief Organization")
    click(ui, "Encrypt and sign transaction")
    page(ui, "Distribution Centre")
    click(ui, "Verify and decrypt package")
    store = db.TransactionStore(normal)
    page(ui, "Dashboard")
    page(ui, "Distribution Centre")
    ui.run()
    assert not store.processed() and len(store.history()) == 1
    ui.text_area[0].set_value(ui.text_area[0].value + " ").run()
    assert "last_result" not in ui.session_state
    assert not any(b.label in {"Approve payment", "Reject payment"} for b in ui.button)
    assert not ui.metric
    click(ui, "Verify and decrypt package")
    click(ui, "Reject payment")
    assert ui.session_state["last_result"]["status"] == "rejected"
    assert not any(b.label in {"Approve payment", "Reject payment"} for b in ui.button)
    assert not store.processed()
    assert [row["status"] for row in store.history()] == ["rejected", "verified", "verified"]


def test_performance_page_measures_exports_and_clears_failed_run(app, monkeypatch):
    import benchmark

    ui, _ = app
    page(ui, "Performance Analysis")
    ui.number_input[0].set_value(1).run()
    click(ui, "Measure operations")
    rows, exports = ui.session_state["benchmarks"]
    assert len(rows) == 7 and json.loads(exports["json"]) == rows
    assert len(ui.get("download_button")) == 3
    assert any("Repetitions per operation: 1" in item.value for item in ui.markdown)

    def unavailable(repetitions):
        raise RuntimeError("Test measurement unavailable")

    monkeypatch.setattr(benchmark, "measure", unavailable)
    ui.number_input[0].set_value(2).run()
    assert not ui.error and any("Measure operations again" in item.value for item in ui.info)
    assert any("Repetitions per operation: 1" in item.value for item in ui.markdown)
    assert ui.session_state["benchmarks"] == (rows, exports)
    assert ui.dataframe[0].value.to_dict("records") == rows and len(ui.get("download_button")) == 3
    ui.number_input[0].set_value(1).run()
    assert not ui.info and ui.session_state["benchmarks"] == (rows, exports)
    click(ui, "Measure operations")
    assert "benchmarks" not in ui.session_state and len(ui.error) == 1
