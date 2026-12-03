"""Textbook RSA for small, user-supplied teaching integers."""

from dataclasses import dataclass

import streamlit as st

from crypto.rsa import gcd, is_probable_prime, modular_exponentiation, modular_inverse


@dataclass(frozen=True)
class TeachingKey:
    n: int
    phi: int
    e: int
    d: int


def derive_key(p, q, e):
    for name, value in (("p", p), ("q", q)):
        if type(value) is not int or not 2 <= value <= 1000:
            raise ValueError(f"{name} must be an integer from 2 through 1000.")
        if not is_probable_prime(value):
            raise ValueError(f"{name} = {value} is composite. Choose a prime.")
    if p == q:
        raise ValueError("Choose two distinct primes.")
    phi = (p - 1) * (q - 1)
    if type(e) is not int or not 1 < e < phi:
        raise ValueError(f"The public exponent must be an integer with 1 < e < {phi}.")
    common = gcd(e, phi)
    if common != 1:
        raise ValueError(f"gcd({e}, {phi}) = {common}. Choose an exponent coprime to the totient.")
    return TeachingKey(p * q, phi, e, modular_inverse(e, phi))


def apply_exponent(value, exponent, modulus, label):
    if type(value) is not int or not 0 <= value < modulus:
        raise ValueError(f"{label} must be an integer between 0 and {modulus - 1}, inclusive.")
    return modular_exponentiation(value, exponent, modulus)


def _example():
    for name in list(st.session_state):
        if name.startswith("rsa_lab_"):
            del st.session_state[name]
    st.session_state.update(rsa_lab_p=61, rsa_lab_q=53, rsa_lab_e=17, rsa_lab_message=65)


def rsa_lab():
    st.subheader("RSA · Integer arithmetic")
    st.write("These small primes are insecure teaching inputs. The lab displays both key halves so you can check the arithmetic.")
    st.button("Load example", key="rsa_lab_example", on_click=_example)
    st.markdown("### Generate keys")
    state = st.session_state
    inputs = []
    for col, name, label, default in zip(st.columns(3), ("p", "q", "e"),
                                         ("Prime p", "Prime q", "Public exponent e"), (61, 53, 17)):
        widget = f"rsa_lab_{name}"
        state.setdefault(widget, default)
        inputs.append(col.number_input(label, step=1, key=widget))
    p, q, e = inputs
    if state.get("rsa_lab_parameters") != (p, q, e):
        state["rsa_lab_parameters"] = (p, q, e)
        for name in ("rsa_lab_key", "rsa_lab_encrypted", "rsa_lab_recovered"):
            state.pop(name, None)
    if st.button("Generate keys", key="rsa_lab_generate"):
        try:
            state["rsa_lab_key"] = derive_key(p, q, e)
        except ValueError as exc:
            st.error(str(exc))
    key = state.get("rsa_lab_key")
    if key is None:
        st.caption("Choose two distinct primes from 2 through 1000, then generate a teaching key.")
        return

    n, phi, d = key.n, key.phi, key.d
    st.code(f"n = p × q = {p} × {q} = {n}\n"
            f"φ(n) = (p − 1)(q − 1) = {p - 1} × {q - 1} = {phi}\n"
            f"gcd(e, φ(n)) = gcd({e}, {phi}) = {gcd(e, phi)}\n"
            f"d = e⁻¹ mod φ(n) = {e}⁻¹ mod {phi} = {d}\n"
            f"(e × d) mod φ(n) = ({e} × {d}) mod {phi} = {(e * d) % phi}", language="text")
    st.write(f"Public key (e, n) = **({e}, {n})** · Teaching private key (d, n) = **({d}, {n})**")
    st.write("The two primes give the modulus n and make its totient easy to calculate. "
             "The keys have different roles. In this exercise the public key encrypts and the private key decrypts. "
             "The private exponent d is the modular inverse of e modulo φ(n). With small teaching inputs, "
             "e and d can be equal. Anyone who knows e then also knows d, so such keys are unsuitable for secure RSA.")
    with st.expander("Square-and-multiply and RSA security"):
        st.write("The algorithm reads exponent bits from right to left. For each 1 bit it multiplies the running result by the current base. "
                 "It squares the base for the next bit and reduces modulo n at each step, keeping the numbers small.")
        st.write("Anyone may use the public key to encrypt. Recovering the two factors from a properly generated large modulus is computationally difficult. "
                 "Keep the factors and d secret because they enable decryption. Textbook RSA is deterministic and malleable. "
                 "ReliefShield encrypts the full record efficiently with AES-GCM and wraps only its short AES key with RSA-2048 OAEP.")

    st.markdown("### Encrypt a message")
    state.setdefault("rsa_lab_message", 65)
    message = st.number_input(f"Message M (0–{n - 1})", step=1, key="rsa_lab_message")
    if state.get("rsa_lab_original") != message:
        state["rsa_lab_original"] = message
        state.pop("rsa_lab_encrypted", None)
        state.pop("rsa_lab_recovered", None)
    if st.button("Encrypt message", key="rsa_lab_encrypt"):
        try:
            state["rsa_lab_encrypted"] = apply_exponent(message, e, n, "Message")
        except ValueError as exc:
            st.error(str(exc))
    generated = state.get("rsa_lab_encrypted")
    if generated is not None:
        st.code(f"C = M^e mod n = {message}^{e} mod {n} = {generated}", language="text")

    st.markdown("### Decrypt a ciphertext")
    source = st.radio("Ciphertext source", ["Generated ciphertext", "Manual ciphertext"],
                      horizontal=True, key="rsa_lab_source")
    manual = source == "Manual ciphertext"
    ciphertext = generated
    if manual:
        ciphertext = st.number_input(f"Ciphertext C (0–{n - 1})", value=None, step=1, key="rsa_lab_cipher")
    if state.get("rsa_lab_decryption_input") != (source, ciphertext):
        state["rsa_lab_decryption_input"] = (source, ciphertext)
        state.pop("rsa_lab_recovered", None)
    if st.button("Decrypt message", key="rsa_lab_decrypt", disabled=ciphertext is None):
        try:
            state["rsa_lab_recovered"] = apply_exponent(ciphertext, d, n, "Ciphertext")
        except ValueError as exc:
            st.error(str(exc))
    recovered = state.get("rsa_lab_recovered")
    if recovered is not None:
        st.code(f"M = C^d mod n = {ciphertext}^{d} mod {n} = {recovered}", language="text")
        if not manual:
            if recovered == message:
                st.success(f"Recovered {recovered} matches the original message {message}.")
            else:
                st.error("Recovered value differs from the original message.")
