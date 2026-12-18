#!/usr/bin/env python3
"""ZIP 273 single-key spends with a ZIP 274 Bonsai signature.

The Rust reference signed one synthetic v7 input, and the keys of two ZIP 274
test vectors signed an arbitrary digest. Recompute the input's ZIP 248 digest
and check each answer with the independent Python verifier. See
zip_0273_bonsai.md for the transaction and how to reproduce the signatures.
"""

from pathlib import Path

from . import zip_0248, zip_0248_pq
from .output import render_args, render_tv
from .zip_0248_tx import FEE, TRANSPARENT, encode_envelope
from .zip_0273 import script_commitment, single_key_body
from .zip_0273_data.verify import message_with_context, verify

DATA = Path(__file__).resolve().parent / "zip_0273_data"
CONTEXT = b"ZcashT"
# ZIP 274's mode, K and S for each reference key. These are public test values.
KEYS = {
    "regular": (0, bytes([1]) * 40, bytes([3]) * 20),
    "fixture-key-message-130": (
        0,
        bytes.fromhex(
            "c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f99abf5075162bcce1"
        ),
        bytes.fromhex("c7dafd90b356690c2fc2e5f89bbe5174172acde0"),
    ),
    "custody-high-position": (1, bytes(range(40)), bytes(range(40, 60))),
}
# The ZIP 274 test vectors whose keys sign the arbitrary digest 00 01 … 1f.
ZIP_0274_KEYS = ("fixture-key-message-130", "custody-high-position")
ZIP_0274_DIGEST = bytes(range(32))


def reference(name):
    """The 40-byte public key and the signature that the Rust reference gave."""
    answer = bytes.fromhex((DATA / f"{name}.txt").read_text())
    return answer[:40], answer[40:]


# PQ input 0 spends 1,000,000 zatoshis and pays 750,000 to the same body.
PREVOUT = bytes(range(32)) + zip_0248.le(0, 4)
SEQUENCE = 0xFFFFFFFF
OUTPUT_VALUE = 750_000
DELTAS = [(TRANSPARENT, 0, 250_000), (FEE, 0, -250_000)]


def spend_digest(commitment):
    inputs = [(PREVOUT, SEQUENCE)]
    outputs = [zip_0248.pq_coin(OUTPUT_VALUE, commitment)]
    effects = zip_0248.transparent_effects([], [], pq_inputs=inputs, pq_outputs=outputs)
    tx = zip_0248.transaction(
        deltas=DELTAS, effects=[(TRANSPARENT, 0, effects)], expiry_height=0,
    )
    coins = [(1_000_000, 0, 1, commitment)]
    _, digests = zip_0248_pq.signature_digests(tx["txid"], [], inputs, [], [], coins)
    return digests[0]


def input_script(signature, body):
    """OP_PUSHDATA2 pushes the signature, then a direct push gives the body."""
    return b"\x4d" + zip_0248.le(len(signature), 2) + signature + bytes([len(body)]) + body


def signed_transaction(commitment, script):
    effects = (
        b"\x00\x00"  # No legacy inputs or outputs.
        + b"\x01" + PREVOUT + zip_0248.le(SEQUENCE, 4)
        + b"\x01" + zip_0248.pq_coin(OUTPUT_VALUE, commitment)
        + zip_0248.le(zip_0248.LOCK_TIME, 4)
    )
    auth = zip_0248.SIGHASH_INFO + zip_0248.vector(script)
    return encode_envelope(
        zip_0248.header(0), DELTAS, [(TRANSPARENT, 0, effects)], [(TRANSPARENT, 0, auth)],
    )


def row(name, key, body, commitment, public_key, signature, tx, digest, context,
        signature_valid, valid):
    mode, k, s = KEYS[key]
    return {
        "name": name,
        "mode": mode,
        "k": k,
        "s": s,
        "body": body,
        "commitment": commitment,
        "public_key": public_key,
        "signature": signature,
        "input_script": input_script(signature, body),
        "tx": tx,
        "digest": digest,
        "context": context,
        "signing_message": message_with_context(digest, context),
        "signature_valid": signature_valid,
        "valid": valid,
    }


def corpus():
    public_key, signature = reference("regular")
    body = single_key_body(public_key)
    commitment = script_commitment(body)
    digest = spend_digest(commitment)
    tx = signed_transaction(commitment, input_script(signature, body))

    def changed(data):
        return data[:-1] + bytes([data[-1] ^ 1])

    # Keep the digest fixed when testing the commitment check in isolation.
    cases = [
        ("valid", CONTEXT, digest, signature, commitment),
        ("wrong_context", changed(CONTEXT), digest, signature, commitment),
        ("wrong_message", CONTEXT, changed(digest), signature, commitment),
        ("wrong_signature", CONTEXT, digest, changed(signature), commitment),
        ("wrong_commitment", CONTEXT, digest, signature, changed(commitment)),
    ]
    result = []
    for name, context, message, sig, expected_commitment in cases:
        signature_valid = verify(public_key, message, sig, context)
        valid = signature_valid and expected_commitment == commitment
        if signature_valid != (name in ("valid", "wrong_commitment")) or valid != (name == "valid"):
            raise ValueError(f"{name}: unexpected Bonsai or script commitment result")
        # Each control changes one verifier input, so only the valid row has a transaction.
        result.append(row(name, "regular", body, expected_commitment, public_key, sig,
                          tx if name == "valid" else b"", message, context,
                          signature_valid, valid))

    for name in ZIP_0274_KEYS:
        public_key, signature = reference(name)
        body = single_key_body(public_key)
        commitment = script_commitment(body)
        if not verify(public_key, ZIP_0274_DIGEST, signature, CONTEXT):
            raise ValueError(f"{name}: the Bonsai signature does not verify")
        result.append(row(name, name, body, commitment, public_key, signature, b"",
                          ZIP_0274_DIGEST, CONTEXT, True, True))
    return result


def main():
    render_tv(
        render_args(),
        "zcash_test_vectors/zip_0273_bonsai",
        (
            ("name", "&'static str"),
            ("mode", "u8"),
            ("k", "[u8; 40]"),
            ("s", "[u8; 20]"),
            ("body", "[u8; 42]"),
            ("commitment", "[u8; 32]"),
            ("public_key", "[u8; 40]"),
            ("signature", "[u8; 7812]"),
            ("input_script", "[u8; 7858]"),
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("digest", "[u8; 32]"),
            ("context", "&'static [u8]"),
            ("signing_message", "[u8; 40]"),
            ("signature_valid", "bool"),
            ("valid", "bool"),
        ),
        corpus(),
    )


if __name__ == "__main__":
    main()
