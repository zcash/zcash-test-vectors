#!/usr/bin/env python3
"""Check Zakura's frozen answers, then explicitly bridge the two ZIP 248 drafts."""

import hashlib
import importlib.util
from pathlib import Path
import struct

from .output import render_args, render_tv

ROOT = Path(__file__).resolve().parent / "zip_0248_data"
REVISION = "a50463f481bccb8eff0ac2429bb206293f22174d"
REFERENCE_HASHES = {
    "oracle.py": "d4df29d61743bfbcf10fb8889e453560da2effc3e718ae86081597d59c770fb3",
    "vectors.rs": "cacc9fea8b74e8e290ace9f78146e40795b18354d555d1bc4792671b3fc96145",
}
# The reference's personalizations that the current ZIP 248 draft replaces. Each
# reference personalization is used only for the digest that the replacement names.
CURRENT_PERSONALIZATIONS = {
    b"ZTxIdHeadersHash": b"ZTxIdHeadersH_v7",
    b"ZTxAuthTransHash": b"ZTxAuthTransH_v7",
}
# Local NU8 fixture identifiers, not protocol assignments.
VERSION_GROUP_ID = 0x6E755F38
BRANCH_ID = 0xFFFFFFFB


def load_oracle():
    spec = importlib.util.spec_from_file_location("zakura_oracle", ROOT / "zakura/oracle.py")
    module = importlib.util.module_from_spec(spec)
    # The pinned oracle uses assertions for parsing and frozen-answer checks.
    # Compile its unmodified source with those checks enabled, even under -O.
    source = spec.loader.get_source(spec.name)
    exec(compile(source, spec.origin, "exec", optimize=0), module.__dict__)
    return module


def encode(oracle, header, deltas, effects, auths):
    def bundles(entries):
        return oracle.cs(len(entries)) + b"".join(
            oracle.cs(t) + oracle.cs(v) + oracle.cs(len(p)) + p for t, v, p in entries
        )
    return (
        header + oracle.cs(len(deltas))
        + b"".join(oracle.cs(t) + oracle.cs(v) + struct.pack("<q", x) for t, v, x in deltas)
        + bundles(effects) + bundles(auths)
    )


def lockbox_deposits(oracle, value):
    """Encode one legacy lockbox value as `mLockboxDeposits` into lockbox identifier 0."""
    return oracle.cs(1) + oracle.cs(0) + struct.pack("<Q", value) if value else oracle.cs(0)


def bridge(oracle, tx):
    """Relocate lock time for transparent inputs, map the coinbase lockbox value to
    `mLockboxDeposits`, and substitute local identifiers.

    Without transparent inputs, the old lock time has no effect and is omitted.
    """
    header, _, deltas, effects, auths = oracle.parse(tx)
    version, _, _, lock_time, expiry = struct.unpack("<IIIII", header)
    adapted = []
    for t, v, payload in effects:
        if t == 0 and oracle.transparent_effects(payload)[0]:
            payload += struct.pack("<I", lock_time)
        if t == 1:
            (lockbox,) = struct.unpack("<Q", payload[12:20])
            payload = payload[:12] + lockbox_deposits(oracle, lockbox) + payload[20:]
        adapted.append((t, v, payload))
    header = struct.pack("<IIII", version, VERSION_GROUP_ID, BRANCH_ID, expiry)
    return encode(oracle, header, deltas, adapted, auths)


def current_draft_oracle():
    """Apply lock-time relocation, `mLockboxDeposits` and the corresponding hash personalizations."""
    oracle = load_oracle()
    old_parse = oracle.parse
    old_transparent = oracle.transparent_effects
    old_hash = oracle.H

    def parse(tx):
        # The old parser only needs its common-header width adjusted. Insert a
        # zero lock time for it, then restore the exact four-field hash preimage.
        padded = tx[:12] + bytes(4) + tx[12:]
        _, branch, deltas, effects, auths = old_parse(padded)
        return tx[:16], branch, deltas, effects, auths

    def transparent(payload):
        n_inputs = oracle.R(payload).cs()
        return old_transparent(payload[:-4] if n_inputs else payload)

    def transparent_digest(payload):
        inputs, outputs = transparent(payload)
        prevouts = old_hash(b"ZTxIdPrevoutHash", b"".join(p for p, _ in inputs))
        sequences = old_hash(b"ZTxIdSequencHash", b"".join(struct.pack("<I", s) for _, s in inputs))
        outputs = old_hash(b"ZTxIdOutputsHash", b"".join(outputs))
        lock_time = payload[-4:] if inputs else b""
        return old_hash(b"ZTxIdTranspaH_v7", prevouts + sequences + outputs + lock_time)

    def hash_current(person, data=b""):
        return old_hash(CURRENT_PERSONALIZATIONS.get(person, person), data)

    def coinbase_digest(payload, check_values=False):
        r = oracle.R(payload)
        height = r.u32()
        subsidy = r.u64()
        deposits = [(r.cs(), r.u64()) for _ in range(r.cs())]
        data = r.take(r.cs())
        n = r.cs()
        signals = r.take(2 * n)
        poll = r.take(16) if n > 0 else b""
        r.done()
        if check_values:
            ids = [i for i, _ in deposits]
            assert ids == sorted(set(ids)), "lockbox identifiers do not strictly ascend"
            assert all(1 <= value <= 21_000_000 * 100_000_000 for _, value in deposits)
            total = sum(value for _, value in deposits)
            assert 1 <= height <= 499999999 and total <= subsidy and len(data) <= 94
            codes = signals[0::2]
            assert all(codes[i] < codes[i + 1] for i in range(len(codes) - 1))
        preimage = (struct.pack("<I", height) + struct.pack("<Q", subsidy)
                    + oracle.cs(len(deposits))
                    + b"".join(oracle.cs(i) + struct.pack("<Q", value) for i, value in deposits)
                    + oracle.cs(len(data)) + data + oracle.cs(n) + signals + poll)
        return old_hash(b"ZTxIdCoinbasHash", preimage)

    oracle.parse = parse
    oracle.coinbase_effects_digest = coinbase_digest
    oracle.transparent_effects = transparent
    oracle.transparent_effects_digest = transparent_digest
    oracle.H = hash_current
    return oracle



def pq_draft_oracle():
    """`current_draft_oracle` with the PQ transparent lists that ZIP 248 adds for ZIP 273."""
    oracle = current_draft_oracle()
    H = oracle.H
    cs = oracle.cs
    old_digests = oracle.digests

    def transparent_lists(payload):
        r = oracle.R(payload)
        inputs = [(r.take(36), r.u32()) for _ in range(r.cs())]
        outputs = []
        for _ in range(r.cs()):
            value = r.take(8)
            script = r.take(r.cs())
            outputs.append(value + cs(len(script)) + script)
        pq_inputs = [(r.take(36), r.u32()) for _ in range(r.cs())]
        # A format 0 PQ output: value, format, scheme and a 32-byte commitment.
        pq_outputs = [r.take(42) for _ in range(r.cs())]
        lock_time = r.take(4) if inputs or pq_inputs else b""
        r.done()
        return inputs, outputs, pq_inputs, pq_outputs, lock_time

    def transparent(payload):
        inputs, outputs, _, _, _ = transparent_lists(payload)
        return inputs, outputs

    def transparent_digest(payload):
        inputs, outputs, pq_inputs, pq_outputs, lock_time = transparent_lists(payload)
        pq = H(
            b"ZTxIdPqTrnspHash",
            cs(len(pq_inputs)) + b"".join(p + struct.pack("<I", s) for p, s in pq_inputs)
            + cs(len(pq_outputs)) + b"".join(pq_outputs),
        )
        return H(
            b"ZTxIdTranspaH_v7",
            H(b"ZTxIdPrevoutHash", b"".join(p for p, _ in inputs))
            + H(b"ZTxIdSequencHash", b"".join(struct.pack("<I", s) for _, s in inputs))
            + H(b"ZTxIdOutputsHash", b"".join(outputs))
            + pq + lock_time,
        )

    def transparent_auth_digest(payload, n_inputs, variant0_only):
        # Legacy records come first; every record after them belongs to a PQ input.
        r = oracle.R(payload)
        parts = []
        while r.i < len(r.b):
            info = oracle.sighash_info(r, variant0_only)
            script = r.take(r.cs())
            parts.append(info + cs(len(script)) + script)
        assert len(parts) >= n_inputs, "fewer authorizing records than legacy inputs"
        pq = H(b"ZTxAuthPqTrnHash", b"".join(parts[n_inputs:]))
        return H(b"ZTxAuthTransH_v7", b"".join(parts[:n_inputs]) + pq)

    def digests(tx, variant0_only=True):
        # The pinned digest dispatcher passes only the legacy input count.
        # Check both authorizing sequences against their effecting counts first.
        _, _, _, effects, auths = oracle.parse(tx)
        payloads = {t: p for t, _, p in effects}
        for t, _, payload in auths:
            if t == 0:
                inputs, _, pq_inputs, _, _ = transparent_lists(payloads[0])
                r = oracle.R(payload)
                for _ in range(len(inputs) + len(pq_inputs)):
                    oracle.sighash_info(r, variant0_only)
                    r.take(r.cs())
                r.done()
        return old_digests(tx, variant0_only)

    def signature_digest(txid, amounts, scripts, t, v, context, pq_coins=()):
        amounts_digest = H(b"ZTxTrAmountsHash", b"".join(struct.pack("<q", a) for a in amounts))
        scripts_digest = H(b"ZTxTrScriptsHash", b"".join(cs(len(s)) + s for s in scripts))
        pq_digest = H(b"ZTxPqSpentOutHsh", b"".join(pq_coins))
        return H(
            b"ZcashSigHash_v7_",
            b"\x00" + txid + amounts_digest + scripts_digest + pq_digest + cs(t) + cs(v) + context,
        )

    oracle.transparent_effects = transparent
    oracle.transparent_effects_digest = transparent_digest
    oracle.transparent_auth_digest = transparent_auth_digest
    oracle.digests = digests
    oracle.signature_digest = signature_digest
    return oracle


def corpus():
    for name, expected in REFERENCE_HASHES.items():
        if hashlib.sha256((ROOT / "zakura" / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"{name} differs from the pinned reference at {REVISION}")
    original = load_oracle()
    current = current_draft_oracle()
    vectors = original.read_vectors(str(ROOT / "zakura/vectors.rs"))
    if not vectors:
        raise ValueError("no source vectors")
    result = []
    signatures = 0
    for vector in vectors:
        # Check the upstream frozen answers before making any adaptations.
        signatures += original.check_vector(vector)
        tx = bridge(original, bytes.fromhex(vector["tx"]))
        current.check_plausible(tx, vector["amounts"])
        txid, auth, info = current.digests(tx)
        labels = []
        digests = []
        inputs = next((current.transparent_effects(p)[0] for t, _, p in info["effects"] if t == 0), [])
        for label, _ in vector["sigs"]:
            parts = label.split()
            if parts[0] == "t":
                index = int(parts[1])
                prevout, sequence = inputs[index]
                script = vector["scripts"][index]
                context = (
                    prevout + struct.pack("<q", vector["amounts"][index])
                    + current.cs(len(script)) + script
                    + struct.pack("<IH", sequence, index)
                )
                bundle_type = 0
            else:
                bundle_type = int(parts[1])
                context = b"" if parts[2] == "b" else struct.pack("<H", int(parts[2]))
            digest = current.signature_digest(
                txid, vector["amounts"], vector["scripts"], bundle_type, 0, context,
            )
            labels.append(label)
            digests.append(digest)
        result.append({
            "tx": tx,
            "txid": txid,
            "auth_digest": auth,
            "amounts": vector["amounts"],
            "script_pubkeys": vector["scripts"],
            "signature_labels": ";".join(labels),
            "signature_digests": digests,
        })
    return result, len(vectors), signatures


def main():
    args = render_args()
    vectors, _, _ = corpus()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248_zakura",
        (
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("txid", "[u8; 32]"),
            ("auth_digest", "[u8; 32]"),
            ("amounts", "&'static [i64]"),
            ("script_pubkeys", {"rust_type": "&'static [&'static [u8]]", "bitcoin_flavoured": False}),
            ("signature_labels", "&'static str"),
            ("signature_digests", "&'static [[u8; 32]]"),
        ),
        vectors,
    )


if __name__ == "__main__":
    main()
