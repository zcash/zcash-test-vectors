#!/usr/bin/env python3
"""ZIP 273 single-key spends with a ZIP 274 Bonsai signature.

The Rust reference signed one synthetic v7 input. Recompute its ZIP 248
digest and check each answer with the independent Python verifier. See
zip_0273_bonsai.md for the transaction and how to reproduce the signature.
"""

from hashlib import blake2b
from pathlib import Path

from . import zip_0248, zip_0248_pq
from .output import render_args, render_tv
from .zip_0273_data.verify import message_with_context, verify

REFERENCE = Path(__file__).resolve().parent / "zip_0273_data" / "regular.txt"
CONTEXT = b"ZcashT"


def spend_digest(commitment):
    """PQ input 0 spends 1,000,000 zatoshis and pays 750,000 to the same body."""
    prevout = bytes(range(32)) + zip_0248.le(0, 4)
    inputs = [(prevout, 0xFFFFFFFF)]
    outputs = [zip_0248.pq_coin(750_000, commitment)]
    effects = zip_0248.transparent_effects([], [], pq_inputs=inputs, pq_outputs=outputs)
    tx = zip_0248.transaction(
        deltas=[(0, 0, 250_000), (5, 0, -250_000)],
        effects=[(0, 0, effects)], expiry_height=0,
    )
    coins = [(1_000_000, 0, 1, commitment)]
    _, digests = zip_0248_pq.signature_digests(tx["txid"], [], inputs, [], [], coins)
    return digests[0]


def corpus():
    reference = bytes.fromhex(REFERENCE.read_text())
    public_key, signature = reference[:40], reference[40:]
    # Push the 40-byte key, then OP_CHECKPQSIG.
    body = b"\x28" + public_key + b"\xba"
    commitment = blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest()
    digest = spend_digest(commitment)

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
        result.append({
            "name": name,
            "body": body,
            "commitment": expected_commitment,
            "public_key": public_key,
            "signature": sig,
            "digest": message,
            "context": context,
            "signing_message": message_with_context(message, context),
            "signature_valid": signature_valid,
            "valid": valid,
        })
    return result


def main():
    render_tv(
        render_args(),
        "zcash_test_vectors/zip_0273_bonsai",
        (
            ("name", "&'static str"),
            ("body", "[u8; 42]"),
            ("commitment", "[u8; 32]"),
            ("public_key", "[u8; 40]"),
            ("signature", "[u8; 7812]"),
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
