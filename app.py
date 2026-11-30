"""Streamlit interface for the educational ReliefShield prototype."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
import uuid

import streamlit as st

from crypto.hybrid import package_digest
from crypto.rsa import generate_keypair
from database.db import TransactionStore
from services.attack_simulator import run_attack_suite
from services.issuer import issue_payment
from services.receiver import process_package


st.set_page_config(page_title="ReliefShield", page_icon="🛡️", layout="wide")


@st.cache_resource
def demo_keys():
    """Create separate in-memory demo keys: issuer signing and centre encryption."""
    return generate_keypair(2048), generate_keypair(2048)


@st.cache_resource
def attack_keys():
    return generate_keypair(2048), generate_keypair(2048)


@st.cache_resource
def transaction_store():
    return TransactionStore("data/reliefshield.sqlite3")


def _json_text(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def _status(ok: bool, title: str, detail: str) -> None:
    (st.success if ok else st.error)(f"**{title}:** {detail}")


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


def organization_page() -> None:
    st.title("Relief Organization")
    st.write("Create a synthetic beneficiary payment record and export its signed encrypted package.")
    with st.form("beneficiary_form"):
        col1, col2 = st.columns(2)
        with col1:
            transaction_id = st.text_input("Transaction ID", value=f"RS-{uuid.uuid4().hex[:12].upper()}")
            beneficiary_id = st.text_input("Beneficiary ID", value=f"BEN-{uuid.uuid4().hex[:8].upper()}")
            beneficiary_name = st.text_input("Beneficiary name", value="Asha Demo")
            district = st.text_input("District", value="Demo District")
            state = st.text_input("State", value="Assam")
        with col2:
            disaster_type = st.selectbox("Disaster type", ["Flood", "Cyclone", "Earthquake", "Drought", "Other"])
            relief_amount = st.number_input("Relief amount (Rs.)", min_value=1, value=5000, step=500)
            distribution_centre = st.text_input("Distribution centre", value="centre-demo")
            timestamp = st.text_input("Timestamp (UTC)", value=datetime.now(timezone.utc).isoformat(timespec="seconds"))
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
            package = issue_payment(record, centre[0], issuer[1], "relief-org-demo", "centre-demo")
            st.session_state["record"] = record
            st.session_state["package"] = package
            st.success("Transaction encrypted and signed.")
        except (ValueError, TypeError) as exc:
            st.error(f"Could not create transaction: {exc}")

    if "package" in st.session_state:
        package = st.session_state["package"]
        record = st.session_state["record"]
        st.markdown("### Created transaction")
        with st.expander("Original synthetic beneficiary record", expanded=True):
            st.json(record)
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Encrypted beneficiary ciphertext (base64)**")
            st.code(package["ciphertext"], language="text")
            st.markdown("**Encrypted AES key (RSA-OAEP, base64)**")
            st.code(package["encrypted_aes_key"], language="text")
        with col_b:
            st.markdown("**Package SHA-256**")
            st.code(package_digest(package), language="text")
            st.markdown("**RSA-PSS digital signature (base64)**")
            st.code(package["signature"], language="text")
        st.download_button("Download secure transaction package", _json_text(package),
                           file_name=f"{record['transaction_id']}.json", mime="application/json")
        st.caption("The package excludes issuer/centre private keys and the plaintext AES key.")


def distribution_page() -> None:
    st.title("Distribution Centre")
    st.write("Verify the sender, recover the record, check replay status, then record a simulated decision.")
    default = _json_text(st.session_state["package"]) if "package" in st.session_state else ""
    upload = st.file_uploader("Import package JSON", type=["json"])
    if upload is not None:
        try:
            default = upload.getvalue().decode("utf-8")
        except UnicodeDecodeError:
            st.error("Uploaded package is not UTF-8 JSON.")
    package_text = st.text_area("Or paste the secure transaction package", value=default, height=220)
    decision = st.radio("Simulated payment decision after successful validation", ["Approve", "Reject"], horizontal=True)
    if st.button("Verify and process package", type="primary"):
        try:
            package = json.loads(package_text)
            issuer, centre = demo_keys()
            result = process_package(package, centre[1], issuer[0], transaction_store(),
                                     "relief-org-demo", "centre-demo", approve=decision == "Approve")
            st.session_state["last_result"] = result
        except (json.JSONDecodeError, TypeError) as exc:
            st.error(f"Cannot read package JSON: {exc}")
    result = st.session_state.get("last_result")
    if result:
        st.markdown(f"### Result: {result['status'].upper()}")
        for stage in result["stages"]:
            _status(stage["ok"], stage["stage"], stage["detail"])
        st.write(result["message"])
        if result.get("record"):
            st.markdown("**Decrypted record**")
            st.json(result["record"])


def attack_page() -> None:
    st.title("Attack Simulation")
    st.write("Each row below comes from running the actual package and cryptographic verification code.")
    if "package" not in st.session_state:
        st.info("Create a transaction on the Relief Organization page first. A synthetic Rs. 5,000 example will be used if you continue.")
    if st.button("Run all five attack demonstrations", type="primary"):
        issuer, centre = demo_keys()
        attacker, wrong = attack_keys()
        if "package" in st.session_state:
            package = st.session_state["package"]
            record = st.session_state["record"]
        else:
            record = {
                "transaction_id": f"ATTACK-{uuid.uuid4().hex[:10]}", "beneficiary_id": "BEN-DEMO",
                "beneficiary_name": "Asha Demo", "district": "Demo District", "state": "Assam",
                "disaster_type": "Flood", "relief_amount": 5000,
                "distribution_centre": "centre-demo", "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            package = issue_payment(record, centre[0], issuer[1], "relief-org-demo", "centre-demo")
        st.session_state["attack_record"] = record
        st.session_state["attack_results"] = run_attack_suite(
            record, package, issuer[1], issuer[0], centre[1], wrong[1], attacker[1], transaction_store()
        )
    if "attack_record" in st.session_state:
        with st.expander("Original synthetic input record", expanded=True):
            st.json(st.session_state["attack_record"])
    for item in st.session_state.get("attack_results", []):
        st.markdown(f"### {item['attack']}")
        st.write(f"**Input:** {item['input']}  \n**Attack:** {item['detail']}")
        _status(item["rejected"], "Observed result", "Rejected as expected" if item["rejected"] else "Attack was not rejected")
        st.caption(item["reason"])


def history_page() -> None:
    st.title("Transaction History")
    st.write("SQLite stores transaction IDs, attempt timestamps, status, and a short reason. Beneficiary details and cryptographic keys are not stored in the log.")
    store = transaction_store()
    st.markdown("### Processed transaction IDs")
    st.dataframe(store.processed(), use_container_width=True, hide_index=True)
    st.markdown("### All processing attempts")
    st.dataframe(store.history(), use_container_width=True, hide_index=True)


def performance_page() -> None:
    st.title("Performance Analysis")
    st.write("Run measurements on this machine. RSA-2048 key generation is measured once; other operations use the selected repetition count.")
    repetitions = st.number_input("Repetitions per operation", min_value=1, max_value=20, value=3)
    if st.button("Measure operations", type="primary"):
        with st.spinner("Measuring handwritten primitives; RSA key generation can take a little while…"):
            from benchmark import measure, save_results
            result = measure(int(repetitions))
            save_results(result)
            st.session_state["benchmarks"] = result
    results = st.session_state.get("benchmarks")
    if results:
        st.dataframe(results, use_container_width=True, hide_index=True)
        graph = Path("results/benchmark.png")
        if graph.exists():
            st.image(str(graph), caption="Measured execution times (milliseconds)")
        st.download_button("Download measured CSV", Path("results/benchmark.csv").read_bytes(),
                           file_name="reliefshield-benchmark.csv", mime="text/csv")


PAGES = {
    "Dashboard": dashboard,
    "Relief Organization": organization_page,
    "Distribution Centre": distribution_page,
    "Attack Simulation": attack_page,
    "Transaction History": history_page,
    "Performance Analysis": performance_page,
}
with st.sidebar:
    st.title("ReliefShield")
    selected_page = st.radio("Navigation", list(PAGES))
    st.caption("Educational prototype · Synthetic data only")
PAGES[selected_page]()

