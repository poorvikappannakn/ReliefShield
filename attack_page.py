"""Streamlit controls for the five local verification exercises."""

import base64
import sqlite3

import streamlit as st

from crypto.hybrid import ISSUER_ID, MAX_AMOUNT
from services.attack_simulator import (
    ReplayExercise, attempt_access, check_amount, check_ciphertext, check_signer, run_attack_suite,
)


def _run(label, section, selection, operation, *args, **kwargs):
    results = st.session_state["exercise_results"]
    if results.get(section, {}).get("selection") != selection:
        results.pop(section, None)
    if st.button(label):
        try:
            results[section] = {"selection": selection, "value": operation(*args, **kwargs)}
        except ValueError as exc:
            results.pop(section, None)
            st.error(f"Exercise incomplete. {exc}")
    return results.get(section, {}).get("value")


def _check(name, value):
    if value is None:
        st.caption(f"{name} · Not reached")
    elif value:
        st.success(f"{name} · Passed")
    else:
        st.error(f"{name} · Failed")


def _outcome(control, matched):
    if not matched:
        st.warning("Unexpected or incomplete result. Inspect the checks below.")
    elif control:
        st.success("Valid control accepted.")
    else:
        st.success("Attack detected.")


def render_exercises(record, package, issuer, centre, attacker, unrelated):
    # The signature also changes when a newly issued envelope contains the same ID.
    if st.session_state.get("exercise_package") != package["signature"]:
        old = st.session_state.pop("replay_exercise", None)
        if old is not None:
            old.close()
        st.session_state["exercise_package"] = package["signature"]
        st.session_state["exercise_results"] = {}
        st.session_state.pop("quick_results", None)
    st.write(f"Transaction **{record['transaction_id']}** · Authorized amount **Rs. {record['relief_amount']:,}**")
    with st.expander("Original synthetic beneficiary record"):
        st.json(record)
    if st.button("Run all five attack demonstrations", type="primary"):
        st.session_state.pop("quick_results", None)
        try:
            st.session_state["quick_results"] = run_attack_suite(
                record, package, issuer[1], issuer[0], centre[1], unrelated[1], attacker[1])
        except (OSError, sqlite3.Error, ValueError) as exc:
            st.error(f"Quick demonstration incomplete. {exc}")
    for row in st.session_state.get("quick_results", []):
        if row["rejected"]:
            st.success(f"{row['attack']} · Detected. {row['detail']}")
        else:
            st.error(f"{row['attack']} · Unexpected outcome. {row['detail']}")

    with st.expander("1. Unauthorized access · Confidentiality", expanded=True):
        st.write("Try to unwrap the signed package’s AES key, then authenticate and decrypt its beneficiary record.")
        role = st.radio("Recipient key identity", ["Authorized centre", "Unrelated recipient"], horizontal=True)
        chosen = centre if role == "Authorized centre" else unrelated
        result = _run("Attempt decryption", "access", role, attempt_access, package, chosen[1], issuer[0])
        if result:
            authorized = role == "Authorized centre"
            _outcome(authorized, result["record"] is not None if authorized else result["oaep"] is False)
            st.write(f"Selected identity · {role}")
            _check("RSA-OAEP key recovery", result["oaep"])
            _check("AES-GCM authenticated decryption", result["gcm"])
            st.write(result["reason"])
            if result["record"] is not None:
                st.json(result["record"])

    with st.expander("2. Relief amount substitution · Data integrity"):
        st.write("Substitute a freshly encrypted envelope and retain the issued signature. Enter the original amount to verify the untouched package.")
        st.write(f"Original signed record · Rs. {record['relief_amount']:,}")
        amount = st.number_input("Submitted relief amount (Rs.)", min_value=1, max_value=MAX_AMOUNT,
                                 value=record["relief_amount"], step=1)
        result = _run("Verify amount", "amount", amount, check_amount, record, package, amount, centre[0], issuer[0])
        if result:
            control = result["submitted"] == result["original"]
            _outcome(control, result["signature_retained"] and result["verified"] == control)
            st.write(f"Original Rs. {result['original']:,} · Submitted Rs. {result['submitted']:,}")
            st.write(f"Original signature retained · {result['signature_retained']}")
            _check("RSA-PSS signature verification", result["verified"])
            st.write(result["reason"])

    with st.expander("3. Forged request · Issuer authentication"):
        st.write("Sign the same package with either identity. The verifier always uses the configured issuer public key.")
        signer = st.radio("Signing identity", ["Trusted relief organization", "Unauthorized attacker"], horizontal=True)
        selected = issuer if signer == "Trusted relief organization" else attacker
        st.caption(f"Trusted verification identity · {ISSUER_ID}")
        result = _run("Sign and verify", "signer", signer, check_signer, package, selected[1], issuer[0])
        if result:
            control = signer == "Trusted relief organization"
            _outcome(control, result["verified"] == control)
            st.write(f"Signature generated by · {signer}")
            st.code(result["signature"], language="text")
            _check("RSA-PSS signature verification", result["verified"])
            st.write(result["reason"])

    with st.expander("4. Repeated submission · Replay protection"):
        st.write("Submit the same signed package on each click. This exercise has its own SQLite history.")
        if st.button("Reset replay exercise"):
            old = st.session_state.pop("replay_exercise", None)
            if old is not None:
                old.close()
        if "replay_exercise" not in st.session_state:
            st.session_state["replay_exercise"] = ReplayExercise(package)
        replay = st.session_state["replay_exercise"]
        if st.button("Submit the same package"):
            replay.submit(centre[1], issuer[0])
        st.write(f"Successful approvals · {replay.approvals}   |   Total approved · Rs. {replay.approved_amount:,}")
        for row in reversed(replay.store.history()):
            st.write(f"Attempt {row['attempt_id']} · {row['transaction_id']} · **{row['status']}** · {row['detail']}")

    with st.expander("5. Ciphertext tampering · Authenticated encryption"):
        st.write("RSA-PSS authenticates the entire envelope. AES-GCM checks the ciphertext and any associated data. This package uses empty associated data.")
        st.caption("The independent GCM check is a teaching diagnostic. The distribution centre stops on an invalid signature.")
        raw = base64.b64decode(package["ciphertext"], validate=True)
        st.write("Original ciphertext (hex)")
        st.code(raw.hex(" "), language="text")
        mode = st.radio("Ciphertext input", ["Untouched control", "Flip one bit"], horizontal=True)
        index = st.number_input("Byte index (starts at 0)", min_value=0, max_value=len(raw) - 1, value=0)
        bit = st.number_input("Bit position (0 is least significant)", min_value=0, max_value=7, value=0)
        result = _run("Verify ciphertext", "cipher", (mode, index, bit), check_ciphertext,
                      package, centre[1], issuer[0], index, bit, flip=mode == "Flip one bit")
        if result:
            control = mode == "Untouched control"
            _outcome(control, result["pss"] == control and result["gcm"] == control)
            st.write(f"Byte {index}, bit {bit} · {result['before']:02x} → {result['after']:02x} "
                     f"({result['before']:08b} → {result['after']:08b})")
            st.write("Submitted ciphertext (hex)")
            st.code(result["submitted_hex"], language="text")
            _check("RSA-PSS package signature", result["pss"])
            _check("Independent AES-GCM authentication", result["gcm"])
            st.write(result["reason"])
