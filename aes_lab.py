"""Single-block AES teaching page. All inputs are local educational examples."""

import json

import streamlit as st

from crypto.aes import BLOCK_SIZE, INV_SBOX, RCON, SBOX, decrypt_block, encrypt_block, expand_key


EXAMPLE_TEXT = "Two One Nine Two"
EXAMPLE_KEY = "Thats my Kung Fu"
TEXT, HEX = "UTF-8 text", "Hexadecimal"
EXPLANATIONS = {
    "SubBytes": "Replace each byte using the AES S-box. Its high and low hex digits select the row and column.",
    "ShiftRows": "Rotate rows 0, 1, 2 and 3 to the left by 0, 1, 2 and 3 positions.",
    "MixColumns": "Combine the four bytes in each column using finite-field multiplication and XOR. The first output uses coefficients 02, 03, 01, 01.",
    "AddRoundKey": "XOR each state byte with the round-key byte in the same position. Applying the same XOR twice restores the byte.",
    "InvShiftRows": "Rotate rows 0, 1, 2 and 3 to the right by 0, 1, 2 and 3 positions.",
    "InvSubBytes": "Use the inverse AES S-box to undo each byte substitution.",
    "InvMixColumns": "Undo column mixing with the inverse matrix in the same finite field. Its first row uses 0e, 0b, 0d, 09.",
}


def parse_block(value, mode, label):
    if mode == HEX:
        try:
            data = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"{label} needs pairs of hex digits (00–ff). Spaces between bytes are allowed.") from exc
    else:
        data = value.encode("utf-8")
    if len(data) != BLOCK_SIZE:
        raise ValueError(f"{label} requires exactly 16 bytes. This input has {len(data)} bytes.")
    return data


def _validated(value, mode, label):
    try:
        return parse_block(value, mode, label)
    except ValueError as exc:
        st.error(str(exc))
        return None


def state_rows(block):
    """AES fills one column at a time, so consecutive row entries are four bytes apart."""
    return [block[row::4] for row in range(4)]


def _matrix(block, label, previous=None):
    rows = []
    for row, values in enumerate(state_rows(block)):
        cells = []
        for col, value in enumerate(values):
            cell = f"`{value:02x}`"
            if previous is not None and value != previous[4 * col + row]:
                cell = f"**{cell}**"
            cells.append(cell)
        rows.append(cells)
    st.caption(label)
    st.table(rows, hide_index=True, hide_header=True, alt=label)


def _rounds(trace, decrypting, key):
    number = st.slider("Execution round", 0, 10, key="aes_lab_round")
    key_number = 10 - number if decrypting else number
    schedule = expand_key(key)
    st.caption(f"Round key K{key_number} · {schedule[16 * key_number:16 * (key_number + 1)].hex(' ')}")
    st.caption("Read each column from top to bottom. Bold bytes changed at this step.")
    for step in trace:
        if step.round_number == number:
            st.markdown(f"**{step.operation}**")
            st.write(EXPLANATIONS[step.operation])
            left, right = st.columns(2)
            label = "Input state"
            if number == 0:
                label = "Initial ciphertext state" if decrypting else "Initial plaintext state"
            with left:
                _matrix(step.before, label)
            with right:
                _matrix(step.after, "Output state", step.before)


def _key_schedule(key):
    cores = []
    expanded = expand_key(key, cores=cores)
    words = [expanded[start:start + 4] for start in range(0, len(expanded), 4)]
    st.write("Four consecutive 4-byte words form one round key. K0 is the educational key you entered.")
    rows = []
    for number in range(11):
        start = 4 * number
        rows.append({"Round key": f"K{number}", "Word indices": f"w[{start}] – w[{start + 3}]",
                     **{f"Word {j + 1}": words[start + j].hex(" ") for j in range(4)}})
    st.table(rows, hide_index=True, alt="The 44 expanded words grouped into eleven round keys")
    index = st.selectbox("Derive a word", range(4, 44), format_func=lambda i: f"w[{i}]", key="aes_lab_word")
    previous = words[index - 1]
    operand = previous
    if index % 4 == 0:
        core = cores[index // 4 - 1]
        st.write("Every fourth word first rotates the previous word left by one byte, applies the S-box to each byte, and XORs the round constant into the first byte.")
        st.code(f"w[{index-1}]   {previous.hex(' ')}\nRotWord   {core.rotated.hex(' ')}\n"
                f"SubWord   {core.substituted.hex(' ')}\nRcon      {core.rcon:02x} 00 00 00\n"
                f"XOR       {core.transformed.hex(' ')}", language="text")
        operand = core.transformed
    else:
        st.write(f"For this word, use w[{index - 1}] directly as the second XOR operand.")
    st.code(f"w[{index}] = w[{index - 4}] XOR {operand.hex(' ')}\n"
            f"      = {words[index - 4].hex(' ')} XOR {operand.hex(' ')}\n"
            f"      = {words[index].hex(' ')}", language="text")


def _load_example():
    for name in list(st.session_state):
        if name.startswith("aes_lab_"):
            del st.session_state[name]
    st.session_state.update(aes_lab_mode=TEXT, aes_lab_plain=EXAMPLE_TEXT, aes_lab_key=EXAMPLE_KEY,
                            aes_lab_source="Generated ciphertext", aes_lab_cipher="", aes_lab_round=0, aes_lab_word=4)


def _reference_tables():
    with st.expander("AES S-box and Inverse S-box"):
        st.write(f"The first hex digit selects the row and the second selects the column. "
                 f"In the forward table, 3C selects row 3 and column C, giving {SBOX[0x3C]:02X}.")
        forward, inverse = st.tabs(["Forward S-box", "Inverse S-box"])
        for tab, label, box in ((forward, "AES S-box", SBOX), (inverse, "Inverse AES S-box", INV_SBOX)):
            rows = []
            for row in range(16):
                cells = {f"{col:X}": f"{box[16 * row + col]:02X}" for col in range(16)}
                rows.append({"Row": f"{row:X}", **cells})
            tab.table(rows, hide_index=True, alt=label)

    with st.expander("MixColumns and InvMixColumns Matrices"):
        st.write("AES defines fixed coefficient matrices independent of the plaintext and key. "
                 "Multiply each state column by the corresponding matrix on the left in GF(2⁸). "
                 "Field addition uses XOR. The final encryption round omits MixColumns.")
        left, right = st.columns(2)
        for panel, label, first_row in ((left, "MixColumns", [2, 3, 1, 1]),
                                        (right, "InvMixColumns", [14, 11, 13, 9])):
            # Each successive coefficient row is the previous row rotated right once.
            rows = [bytes(first_row[-i:] + first_row[:-i]).hex(" ").upper() for i in range(4)]
            panel.caption(label)
            panel.code("\n".join(rows), language="text")


def aes_lab():
    st.subheader("AES-128 · Single block")
    st.write("Use a teaching key and one block of exactly 16 bytes each. Text is encoded as UTF-8. The lab displays your key and adds no padding.")
    st.button("Load example", on_click=_load_example)
    mode = st.radio("Plaintext and key format", [TEXT, HEX], horizontal=True, key="aes_lab_mode")
    st.session_state.setdefault("aes_lab_plain", EXAMPLE_TEXT)
    st.session_state.setdefault("aes_lab_key", EXAMPLE_KEY)
    left, right = st.columns(2)
    with left:
        raw_plain = st.text_input("Plaintext", key="aes_lab_plain")
        plain = _validated(raw_plain, mode, "Plaintext")
    with right:
        raw_key = st.text_input("Educational AES key", key="aes_lab_key")
        key = _validated(raw_key, mode, "Key")

    state = st.session_state
    context = (mode, raw_plain, raw_key)
    if state.get("aes_lab_inputs") != context:
        state["aes_lab_inputs"] = context
        state.pop("aes_lab_generated", None)
        state.pop("aes_lab_trace", None)
    if st.button("Encrypt and visualize", type="primary", disabled=plain is None or key is None):
        trace = []
        state["aes_lab_generated"] = encrypt_block(plain, key, trace=trace)
        state["aes_lab_trace"] = ("Encryption", trace)
    generated = state.get("aes_lab_generated")
    if generated is not None:
        st.caption("Generated ciphertext · hex")
        st.code(generated.hex(), language="text")

    source = st.radio("Decryption input", ["Generated ciphertext", "Enter ciphertext in hex"],
                      horizontal=True, key="aes_lab_source")
    ciphertext = generated
    if source == "Enter ciphertext in hex":
        raw_cipher = st.text_input("Ciphertext (hex)", key="aes_lab_cipher")
        ciphertext = _validated(raw_cipher, HEX, "Ciphertext")
    elif generated is None:
        st.caption("Encrypt the plaintext first, or enter a ciphertext block in hex.")
    if st.button("Decrypt and visualize", disabled=key is None or ciphertext is None):
        trace = []
        decrypt_block(ciphertext, key, trace=trace)
        state["aes_lab_trace"] = ("Decryption", trace)

    direction, trace = state.get("aes_lab_trace", (None, []))
    decrypting = direction == "Decryption"
    if decrypting and ciphertext != trace[0].before:
        state.pop("aes_lab_trace")
        trace = []
    if trace:
        if decrypting:
            recovered = trace[-1].after
            st.caption("Recovered plaintext · hex")
            st.code(recovered.hex(), language="text")
            try:
                decoded = recovered.decode("utf-8")
                st.text(decoded if decoded.isprintable() else json.dumps(decoded, ensure_ascii=False))
            except UnicodeDecodeError:
                st.caption("Recovered bytes do not encode valid UTF-8 text.")
            if plain is None:
                st.info("Enter a valid original block to compare plaintext bytes.")
            elif plain == recovered:
                st.success("Recovered bytes match the original plaintext.")
            else:
                st.warning("Recovered bytes differ from the original plaintext.")
        st.subheader(f"{direction} rounds")
        _rounds(trace, decrypting, key)
    if key is not None:
        with st.expander("AES-128 key expansion"):
            _key_schedule(key)
            with st.popover("Round constants (Rcon)"):
                st.write("During key expansion, the schedule applies RotWord and SubWord, then XORs "
                         "the result with the Rcon word. Only its first byte is nonzero. "
                         "Multiplying by 02 in GF(2⁸) gives the next constant. "
                         "Finite-field reduction turns 80 × 02 into 1B.")
                st.table([{"Round": i, "Rcon word (hex)": f"{value:02X} 00 00 00"}
                          for i, value in enumerate(RCON[1:], start=1)],
                         hide_index=True, alt="AES-128 round constants")
    _reference_tables()
