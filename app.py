"""Streamlit interface for the educational ReliefShield prototype."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
import uuid

import streamlit as st

from crypto.hybrid import CENTRE_ID, DISASTER_TYPES, ISSUER_ID, MAX_AMOUNT, MAX_PACKAGE_BYTES, package_digest
from crypto.rsa import generate_keypair
from database.db import NORMAL_DATABASE, TransactionStore
from attack_page import render_exercises
from aes_lab import aes_lab
from rsa_lab import rsa_lab
from services.issuer import issue_payment
from services.receiver import authorize_payment, input_digest, verify_for_review


st.set_page_config(page_title="ReliefShield", page_icon="🛡️", layout="wide")


@st.cache_resource
def demo_keys():
    """Create separate in-memory demo keys: issuer signing and centre encryption."""
    return generate_keypair(2048), generate_keypair(2048)


@st.cache_resource
def attack_keys():
    return generate_keypair(2048), generate_keypair(2048)


@st.cache_resource
def transaction_store(path):
    return TransactionStore(path)


def _json_text(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def _status(ok: bool | None, title: str, detail: str) -> None:
    if ok is None:
        st.caption(f"{title} · Not reached")
    else:
        (st.success if ok else st.error)(f"**{title}** · {detail}")


def dashboard() -> None:
    st.title("🛡️ ReliefShield")
    st.subheader("Secure disaster relief fund distribution system")
    st.write("A classroom prototype for protecting synthetic beneficiary records and simulated payment authorizations between a relief organization and a distribution centre.")
    left, right = st.columns(2)
    with left:
        st.markdown("### Project objectives")
        st.markdown("- Protect beneficiary record confidentiality with AES-128-GCM.\n- Wrap each fresh AES key for a centre using RSA-OAEP.\n- Authenticate the relief organization with RSA-PSS signatures.\n- Detect tampering and replayed transaction IDs before simulated approval.")
    with right:
        st.markdown("### Sustainable Development Goals")
        st.markdown("- **SDG 1 – No Poverty:** support accountable, targeted relief distribution.\n- **SDG 16 – Peace, Justice and Strong Institutions:** demonstrate integrity, authentication, and auditable transaction handling.")
    st.markdown("### Algorithms in this prototype")
    st.info("AES-128 block rounds and AES-GCM authentication are handwritten in Python. RSA key generation, modular arithmetic, OAEP, and PSS are also implemented in Python. SHA-256 uses `hashlib`; cryptographic random bytes use `secrets`; SQLite and Streamlit provide application support.")
    st.caption("All names and beneficiary details entered here must be synthetic. No real money is transferred.")


def _new_draft():
    return {"transaction_id": f"RS-{uuid.uuid4().hex[:12].upper()}",
            "beneficiary_id": f"BEN-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def _issue_form(draft):
    with st.form(f"beneficiary_form_{draft['transaction_id']}"):
        col1, col2 = st.columns(2)
        with col1:
            transaction_id = st.text_input("Transaction ID", value=draft["transaction_id"], key="draft_tx")
            beneficiary_id = st.text_input("Beneficiary ID", value=draft["beneficiary_id"], key="draft_ben")
            beneficiary_name = st.text_input("Beneficiary name", value="Asha Demo")
            district = st.text_input("District", value="Demo District")
            state = st.text_input("State", value="Assam")
        with col2:
            disaster_type = st.selectbox("Disaster type", DISASTER_TYPES)
            relief_amount = st.number_input("Relief amount (Rs.)", min_value=1, max_value=MAX_AMOUNT, value=5000, step=500)
            distribution_centre = st.text_input("Distribution centre", value=CENTRE_ID, disabled=True)
            timestamp = st.text_input("Timestamp (timezone required)", value=draft["timestamp"], key="draft_time",
                                      help="UTC is the default. Other valid ISO 8601 offsets, such as +05:30, are accepted.")
        submitted = st.form_submit_button("Encrypt and sign transaction", type="primary")
    if submitted:
        issuer, centre = demo_keys()
        record = {
            "transaction_id": transaction_id.strip(), "beneficiary_id": beneficiary_id.strip(),
            "beneficiary_name": beneficiary_name.strip(), "district": district.strip(), "state": state.strip(),
            "disaster_type": disaster_type, "relief_amount": int(relief_amount),
            "distribution_centre": distribution_centre.strip(), "timestamp": timestamp.strip(),
        }
        try:
            package = issue_payment(record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
            st.session_state["record"] = record
            st.session_state["package"] = package
            st.rerun()
        except (ValueError, TypeError) as exc:
            st.error(f"Could not create transaction: {exc}")


def organization_page() -> None:
    st.title("Relief Organization")
    st.write("Create a synthetic beneficiary payment record and export its signed encrypted package.")
    if st.button("New transaction") or "draft" not in st.session_state:
        st.session_state["draft"] = _new_draft()
        for key in ("draft_tx", "draft_ben", "draft_time", "record", "package"):
            st.session_state.pop(key, None)
    if "package" not in st.session_state:
        _issue_form(st.session_state["draft"])
    else:
        st.success("Transaction encrypted and signed.")
        package = st.session_state["package"]
        record = st.session_state["record"]
        st.markdown("### Issued transaction")
        with st.expander("Original synthetic beneficiary record", expanded=True):
            st.json(record)
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Encrypted beneficiary ciphertext (base64)**")
            st.code(package["ciphertext"], language="text")
            st.markdown("**Encrypted AES key (RSA-OAEP, base64)**")
            st.code(package["encrypted_aes_key"], language="text")
        with col_b:
            st.markdown("**SHA-256 of the signed fields**")
            st.code(package_digest(package), language="text")
            st.markdown("**RSA-PSS digital signature (base64)**")
            st.code(package["signature"], language="text")
        st.download_button("Download secure transaction package", _json_text(package),
                           file_name=f"{record['transaction_id']}.json", mime="application/json")
        st.caption("The package excludes issuer/centre private keys and the plaintext AES key.")
        st.caption("Operational RSA identities live in memory. Restarting the Streamlit server or clearing its "
                   "resource cache generates new identities. Earlier downloads may then fail verification or "
                   "decryption. The SQLite transaction ledger persists independently.")


def distribution_page() -> None:
    st.title("Distribution Centre")
    st.write("Verify and decrypt the signed package, then review its details before authorizing a simulated payment.")
    default = _json_text(st.session_state["package"]) if "package" in st.session_state else ""
    upload = st.file_uploader("Import package JSON", type=["json"])
    if upload is None:
        package_text = st.text_area("Or paste the secure transaction package", value=default, height=220)
        source = "paste"
    else:
        source = ("upload", upload.file_id)
        if upload.size > MAX_PACKAGE_BYTES:
            st.session_state.pop("last_result", None)
            st.error("Uploaded package exceeds the JSON size limit.")
            return
        try:
            package_text = upload.getvalue().decode("utf-8")
        except UnicodeDecodeError:
            st.session_state.pop("last_result", None)
            st.error("Uploaded package is not UTF-8 JSON. Replace or remove the upload.")
            return
    selection = (source, input_digest(package_text))
    if st.session_state.get("receiver_input") != selection:
        st.session_state.pop("last_result", None)
        st.session_state["receiver_input"] = selection
    pending = st.session_state.get("last_result", {}).get("status") == "verified"
    if st.button("Verify and decrypt package", type="primary", disabled=pending or not package_text.strip()):
        issuer, centre = demo_keys()
        st.session_state.pop("last_result", None)
        try:
            st.session_state["last_result"] = verify_for_review(
                package_text, centre[1], issuer[0], transaction_store(NORMAL_DATABASE),
            )
        except sqlite3.Error:
            st.error("The transaction database is unavailable. Check history before retrying.")
    result = st.session_state.get("last_result")
    if result:
        st.markdown(f"### Result: {result['status'].upper()}")
        for stage in result["stages"]:
            _status(stage["ok"], stage["stage"], stage["detail"])
        st.write(result["message"])
        if result.get("record"):
            record = result["record"]
            st.subheader("Authenticated beneficiary record")
            st.metric("Relief amount", f"₹{record['relief_amount']:,}")
            for field in ("transaction_id", "beneficiary_id", "beneficiary_name", "district", "state",
                          "disaster_type", "distribution_centre", "timestamp"):
                st.text(f"{field.replace('_', ' ').capitalize()} · {record[field]}")
        if result["status"] == "verified":
            left, right = st.columns(2)
            approve = left.button("Approve payment", key=f"approve_{result['input_digest']}")
            reject = right.button("Reject payment", key=f"reject_{result['input_digest']}")
            if approve or reject:
                issuer, centre = demo_keys()
                st.session_state.pop("last_result", None)
                try:
                    st.session_state["last_result"] = authorize_payment(
                        package_text, result, centre[1], issuer[0], transaction_store(NORMAL_DATABASE),
                        approve=approve and not reject,
                    )
                except sqlite3.Error:
                    st.session_state["receiver_error"] = "The transaction database is unavailable. Check history before retrying."
                except ValueError:
                    st.session_state["receiver_error"] = "Decision unavailable. Check history and verify the package again."
                st.rerun()
    if error := st.session_state.pop("receiver_error", None):
        st.error(error)


def attack_page() -> None:
    st.title("Attack Simulation")
    issuer, centre = demo_keys()
    if "package" in st.session_state:
        record, package = st.session_state["record"], st.session_state["package"]
    else:
        st.info("This exercise uses a synthetic example. Issue a transaction to use your own synthetic record.")
        if "example_package" not in st.session_state:
            record = {
                "transaction_id": f"ATTACK-{uuid.uuid4().hex[:10]}", "beneficiary_id": "BEN-DEMO",
                "beneficiary_name": "Asha Demo", "district": "Demo District", "state": "Assam",
                "disaster_type": "Flood", "relief_amount": 5000, "distribution_centre": CENTRE_ID,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            package = issue_payment(record, centre[0], issuer[1], ISSUER_ID, CENTRE_ID)
            st.session_state["example_package"] = record, package
        record, package = st.session_state["example_package"]
    attacker, unrelated = attack_keys()
    try:
        render_exercises(record, package, issuer, centre, attacker, unrelated)
    except (OSError, sqlite3.Error):
        st.error("The temporary replay ledger is unavailable. Reset the exercise and try again.")


def history_page() -> None:
    st.title("Transaction History")
    st.write("SQLite stores transaction IDs, attempt timestamps, status, and a short reason. Beneficiary details and cryptographic keys are not stored in the log.")
    st.caption("New exercises use temporary ledgers. Older REPLAY-prefixed entries from earlier versions may still appear here.")
    try:
        store = transaction_store(NORMAL_DATABASE)
        processed, attempts = store.processed(), store.history()
    except sqlite3.Error:
        st.error("Could not read transaction history. Check access to the local database.")
        return
    st.markdown("### Latest 500 approved transaction IDs")
    st.dataframe(processed, hide_index=True)
    st.markdown("### Latest 500 processing attempts")
    st.dataframe(attempts, hide_index=True)


def performance_page() -> None:
    from benchmark import BENCHMARK_PLAINTEXT, export_results, measure

    st.title("Performance Analysis")
    st.write("AES-GCM encrypts the beneficiary JSON. RSA-OAEP wraps its short AES key, and RSA-PSS signs the package. Timings below measure these distinct jobs on this machine.")
    st.caption(f"AES input is {len(BENCHMARK_PLAINTEXT):,} bytes. RSA key generation runs once. Each other operation uses the selected repetition count.")
    repetitions = st.number_input("Repetitions per operation", min_value=1, max_value=20, value=3)
    if st.button("Measure operations", type="primary"):
        st.session_state.pop("benchmarks", None)
        try:
            with st.spinner("Measuring handwritten cryptographic operations…"):
                rows = measure(int(repetitions))
                st.session_state["benchmarks"] = rows, export_results(rows)
        except (OSError, RuntimeError, ValueError, ImportError) as exc:
            st.error(f"Measurement or export failed. {exc}")
    if "benchmarks" in st.session_state:
        rows, exports = st.session_state["benchmarks"]
        completed_repetitions = rows[0]["samples"]  # AES encryption uses the run's requested count.
        st.markdown(f"**Completed run · Repetitions per operation: {completed_repetitions}** (RSA key generation ran once.)")
        if repetitions != completed_repetitions:
            st.info(f"The selector now shows {repetitions}. Choose Measure operations again to obtain new measurements.")
        st.dataframe(rows, hide_index=True)
        st.image(exports["png"], caption="Mean and observed range in milliseconds")
        for ext, mime in (("csv", "text/csv"), ("json", "application/json"), ("png", "image/png")):
            st.download_button(f"Download {ext.upper()}", exports[ext],
                               file_name=f"reliefshield-benchmark.{ext}", mime=mime)


def cryptography_lab():
    st.title("Cryptography Lab")
    algorithm = st.radio("Algorithm", ["AES-128", "RSA"], horizontal=True, key="lab_algorithm")
    if algorithm == "AES-128":
        aes_lab()
    else:
        rsa_lab()


PAGES = {
    "Dashboard": dashboard,
    "Relief Organization": organization_page,
    "Distribution Centre": distribution_page,
    "Attack Simulation": attack_page,
    "Transaction History": history_page,
    "Performance Analysis": performance_page,
    "Cryptography Lab": cryptography_lab,
}
with st.sidebar:
    st.title("ReliefShield")
    selected_page = st.radio("Navigation", list(PAGES))
    st.caption("Educational prototype · Synthetic data only")
PAGES[selected_page]()

