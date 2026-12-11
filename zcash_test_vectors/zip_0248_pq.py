#!/usr/bin/env python3
"""Check a pinned post-quantum (PQ) ZIP 248 corpus against its own oracle, then render it.

The corpus and its oracle come from a separate implementation of ZIPs 248 and 273. Its
transactions use the current ZIP 248 wire format, the assigned version group ID and the
assigned NU8 branch ID, so their wire bytes need no adaptation. The current ZIP 248
draft personalizes the transparent authorizing digest differently from the reference,
so generation recomputes each authorizing data commitment after it checks the pinned
one. Usage and coverage: zip_0248_pq.md.
"""

import hashlib
import importlib.util
from pathlib import Path
import re

from . import zip_0248
from .output import render_args, render_tv

ROOT = Path(__file__).resolve().parent / "zip_0248_data"
REVISION = "e487ff86667a2acdddd709f4c239eb891539c3dd"
REFERENCE_HASHES = {
    "oracle.py": "9a2c736e93f7b5f4796b047f121b3a96f72d5d2347ef8d8e42bb821b77244084",
    "pq_vectors.rs": "cb1c51b85f1a7cb74205541d45eadc27b519f1e9b67bc9af18088e18a76e90a9",
}

# The reference's personalizations that the current ZIP 248 draft replaces. The reference
# oracle uses `ZTxAuthTransHash` only for the transparent authorizing digest (A.1.0).
CURRENT_PERSONALIZATIONS = {b"ZTxAuthTransHash": b"ZTxAuthTransH_v7"}

# The coins the vectors' inputs spend, as the reference builds them: each legacy input
# spends 1,000 zatoshis locked by `OP_1`, and the PQ inputs spend these format 0, scheme 1
# coins in input order.
LEGACY_COIN = (1_000, b"\x51")
PQ_COINS = [(700, 0, 1, bytes([0x33]) * 32), (800, 0, 1, bytes([0x44]) * 32)]

# Each vector: its name in `pq_vectors.rs`, how many legacy and PQ inputs it has, and the
# names of its pinned legacy and PQ signature digests.
VECTORS = [
    ("LEGACY", 1, 0, "LEGACY_SIGHASHES", None),
    ("MIXED", 1, 2, "MIXED_LEGACY_SIGHASHES", "PQ_SIGHASHES"),
    ("PQ_ONLY", 0, 2, None, "PQ_ONLY_SIGHASHES"),
    ("PQ_OUTPUTS", 1, 0, "PQ_OUTPUTS_SIGHASHES", None),
    ("COINBASE", 0, 0, None, None),
]


def load_oracle(source=None):
    spec = importlib.util.spec_from_file_location("pq_oracle", ROOT / "pq/oracle.py")
    module = importlib.util.module_from_spec(spec)
    if source is None:
        source = (ROOT / "pq/oracle.py").read_bytes()
    # Keep the reference's parsing assertions enabled even under optimized Python.
    exec(compile(source, spec.origin, "exec", optimize=0), module.__dict__)
    return module


def current_oracle(source):
    """Loads the reference oracle from `source` with the personalizations of the current
    ZIP 248 draft in place of the reference's."""
    oracle = load_oracle(source)
    reference_hash = oracle.H

    def current_hash(person, data=b""):
        return reference_hash(CURRENT_PERSONALIZATIONS.get(person, person), data)

    oracle.H = current_hash
    return oracle


def constants(text):
    """Reads the hex string constants of a Rust file by name. A constant defined as
    another constant's name takes that constant's value."""
    values = {}
    pattern = re.compile(
        r"const ([A-Z0-9_]+): (?:&str|\[&str; \d+\]) =\s*"
        r"(concat!\((.*?)\)|\[(.*?)\]|\"([0-9a-f]*)\"|([A-Z0-9_]+));",
        re.S,
    )
    for m in pattern.finditer(text):
        name, _, concat, array, literal, alias = m.groups()
        if concat is not None:
            values[name] = "".join(re.findall(r'"([0-9a-f]*)"', concat))
        elif array is not None:
            values[name] = re.findall(r'"([0-9a-f]+)"', array)
        elif literal is not None:
            values[name] = literal
        else:
            values[name] = values[alias]
    return values


def corpus():
    references = {}
    for name, expected in REFERENCE_HASHES.items():
        source = (ROOT / "pq" / name).read_bytes()
        if hashlib.sha256(source).hexdigest() != expected:
            raise ValueError(f"{name} differs from the pinned reference at {REVISION}")
        references[name] = source
    oracle = load_oracle(references["oracle.py"])
    current = current_oracle(references["oracle.py"])
    values = constants(references["pq_vectors.rs"].decode())
    names = {name[: -len("_TX")] for name in values if name.endswith("_TX")}
    if names != {name for name, *_ in VECTORS}:
        raise ValueError(f"unexpected vectors {sorted(names)}")
    result = []
    for name, legacy_inputs, pq_inputs, legacy_names, pq_names in VECTORS:
        tx = bytes.fromhex(values[f"{name}_TX"])
        txid, auth, info = oracle.digests(tx)
        if txid.hex() != values[f"{name}_TXID"]:
            raise ValueError(f"{name}: txid")
        if auth.hex() != values[f"{name}_AUTH_COMMITMENT"]:
            raise ValueError(f"{name}: authorizing data commitment")
        # The personalization change affects only authorizing data.
        current_txid, auth, _ = current.digests(tx)
        if current_txid != txid:
            raise ValueError(f"{name}: current txid")
        payloads = dict((t, p) for t, _, p in info["effects"])
        inputs, _, pq, _, _, _ = (
            oracle.transparent_effects(payloads[0]) if 0 in payloads
            else ([], [], [], [], b"", b"")
        )
        if (len(inputs), len(pq)) != (legacy_inputs, pq_inputs):
            raise ValueError(f"{name}: input counts")
        amounts = [LEGACY_COIN[0]] * legacy_inputs
        scripts = [LEGACY_COIN[1]] * legacy_inputs
        coins = PQ_COINS[:pq_inputs]
        labels, digests = signature_digests(txid, inputs, pq, amounts, scripts, coins)
        # This repository's digests must equal the reference's pinned digests and its
        # oracle's.
        pinned = [d for names in (legacy_names, pq_names) if names for d in values[names]]
        oracle_digests = (
            oracle.legacy_signature_digests(tx, amounts, scripts, coins)
            + oracle.pq_signature_digests(tx, amounts, scripts, coins)
        ) if legacy_inputs + pq_inputs else []
        if [d.hex() for d in digests] != pinned or digests != oracle_digests:
            raise ValueError(f"{name}: signature digests")
        result.append({
            "name": name, "tx": tx, "txid": txid, "auth_digest": auth,
            "amounts": amounts, "script_pubkeys": scripts,
            "pq_spent_outputs": [encode_coin(coin) for coin in coins],
            "signature_labels": ";".join(labels), "signature_digests": digests,
            "pq_signing_messages": [
                (j, signing_message(digests[legacy_inputs + j]))
                for j in range(pq_inputs)
            ],
        })
    return result


def encode_coin(coin):
    value, fmt, scheme, commitment = coin
    if fmt != 0:
        raise ValueError("expected a format-0 coin")
    return zip_0248.pq_coin(value, commitment, scheme)


def signing_message(digest):
    """Bonsai's internal M': pure mode, context length, fixed context, then digest."""
    context = b"ZcashT"
    return b"\x00" + bytes([len(context)]) + context + digest


def signature_digests(txid, inputs, pq_inputs, amounts, scripts, coins):
    """Every input's signature digest, computed by `zip_0248`'s own S.1–S.7 from the
    reference txid: `t i` for legacy input i, then `pq j` for PQ input j."""
    if not len(inputs) == len(amounts) == len(scripts):
        raise ValueError("legacy input and spent output counts differ")
    if len(pq_inputs) != len(coins):
        raise ValueError("PQ input and spent output counts differ")
    contexts = [
        (f"t {i}", 0, prevout + zip_0248.le(amount, 8, signed=True) + zip_0248.vector(script)
         + zip_0248.le(seq, 4) + zip_0248.le(i, 2))
        for i, ((prevout, seq), amount, script) in enumerate(zip(inputs, amounts, scripts))
    ] + [
        (f"pq {j}", 0, zip_0248.pq_context(prevout, encode_coin(coin), seq, j))
        for j, ((prevout, seq), coin) in enumerate(zip(pq_inputs, coins))
    ]
    nodes = zip_0248.signature_vectors(
        txid, amounts, scripts, contexts, pq_coins=[encode_coin(coin) for coin in coins]
    )
    labels = [label for label, _, _ in contexts]
    return labels, [bytes(nodes[label]) for label in labels]


def main():
    args = render_args()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248_pq",
        (
            ("name", "&'static str"),
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("txid", "[u8; 32]"),
            ("auth_digest", "[u8; 32]"),
            ("amounts", "&'static [i64]"),
            ("script_pubkeys", {"rust_type": "&'static [&'static [u8]]", "bitcoin_flavoured": False}),
            ("pq_spent_outputs", "&'static [[u8; 42]]"),
            ("signature_labels", "&'static str"),
            ("signature_digests", "&'static [[u8; 32]]"),
            ("pq_signing_messages", {
                "rust_type": "&'static [(u32, &'static [u8])]",
                "bitcoin_flavoured": False,
            }),
        ),
        corpus(),
    )


if __name__ == "__main__":
    main()
