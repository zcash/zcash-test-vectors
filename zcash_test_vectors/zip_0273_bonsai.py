#!/usr/bin/env python3
"""ZIP 273 single-key spends with a ZIP 274 Bonsai signature.

The Rust reference signed one synthetic v7 input, and the keys of two ZIP 274
test vectors signed an arbitrary digest. Recompute the input's ZIP 248 digest
and check each answer with the independent Python verifier. See
zip_0273_bonsai.md for the transaction and how to reproduce the signatures.
"""

from hashlib import blake2b
from pathlib import Path

from . import zip_0248, zip_0248_pq
from .output import render_args, render_tv
from .zip_0273_data.verify import message_with_context, verify

DATA = Path(__file__).resolve().parent / "zip_0273_data"
CONTEXT = b"ZcashT"
# The ZIP 274 test vectors whose keys sign the arbitrary digest 00 01 … 1f.
ZIP_0274_KEYS = ("fixture-key-message-130", "custody-high-position")
ZIP_0274_DIGEST = bytes(range(32))


def reference(name):
    """The 40-byte public key and the signature that the Rust reference gave."""
    answer = bytes.fromhex((DATA / f"{name}.txt").read_text())
    return answer[:40], answer[40:]


def single_key_body(public_key):
    """Push the 40-byte key, then OP_CHECKPQSIG. Returns the body and its commitment."""
    body = b"\x28" + public_key + b"\xba"
    return body, blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest()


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


def row(name, body, commitment, public_key, signature, digest, context, signature_valid, valid):
    return {
        "name": name,
        "body": body,
        "commitment": commitment,
        "public_key": public_key,
        "signature": signature,
        "digest": digest,
        "context": context,
        "signing_message": message_with_context(digest, context),
        "signature_valid": signature_valid,
        "valid": valid,
    }


def corpus():
    public_key, signature = reference("regular")
    body, commitment = single_key_body(public_key)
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
        result.append(row(name, body, expected_commitment, public_key, sig, message, context,
                          signature_valid, valid))

    for name in ZIP_0274_KEYS:
        public_key, signature = reference(name)
        body, commitment = single_key_body(public_key)
        if not verify(public_key, ZIP_0274_DIGEST, signature, CONTEXT):
            raise ValueError(f"{name}: the Bonsai signature does not verify")
        result.append(row(name, body, commitment, public_key, signature, ZIP_0274_DIGEST, CONTEXT,
                          True, True))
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
