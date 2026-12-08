#!/usr/bin/env python3
"""Recompute fixed ZIP 248 digest fixtures using only the Python standard library.

Usage and coverage: zip_0248.md.
No Rust implementation, build product, network access, or random source is used.
"""

import hashlib
import io
from pathlib import Path

from .output import render_args, render_tv
from .zc_utils import write_compact_size

# ZIP 248 draft revision defining the digest encodings implemented below.
SPEC = (
    "https://raw.githubusercontent.com/zcash/zips/"
    "a63a018340c2b7fd0c5e8022f6dc3603951764a8/zips/zip-0248.rst"
)
# Assigned V7 identifiers and common fixture header fields.
VERSION = 0x80000007
VERSION_GROUP_ID = 0x8787A320
BRANCH_ID = 0x42E13092
LOCK_TIME = 0
EXPIRY_HEIGHT = 100
# Fixed byte widths from the bundle definitions.
HASH_SIZE = 32
SIGNATURE_SIZE = 64
SAPLING_PROOF_SIZE = 192
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272
POLL_DIGEST_SIZE = 16
# Orchard flags: enable spends and outputs, without cross-address transfers.
ORCHARD_FLAGS = 0b00000011
# Every signature here uses compactSize(1) || sighashVariant(0).
SIGHASH_INFO = b"\x01\x00"
# The coinbase fixtures' block subsidy less their lockbox deposit.
COINBASE_DELTA = 281_250_000


def le(value, width, signed=False):
    return value.to_bytes(width, "little", signed=signed)


def compact_size(value):
    """Canonical compactSize, including the full unsigned 64-bit range."""
    return write_compact_size(value, allow_u64=True)


def vector(data):
    return compact_size(len(data)) + data


def repeat(byte, count=HASH_SIZE):
    return bytes([byte]) * count


class Digest(bytes):
    """Raw digest bytes with their exact BLAKE2b inputs."""

    def __new__(cls, value, personalization, preimage):
        result = super().__new__(cls, value)
        result.personalization = bytes(personalization)
        result.preimage = bytes(preimage)
        return result


def h(personal, data=b""):
    # BLAKE2b personalizations shorter than 16 bytes are zero-padded by hashlib.
    # Several test-only supplied-digest domains are 15 bytes long.
    if len(personal) > 16:
        raise ValueError("BLAKE2b personalization exceeds 16 bytes")
    return Digest(
        hashlib.blake2b(data, digest_size=HASH_SIZE, person=personal).digest(),
        personal,
        data,
    )


def tagged(entries):
    """T.3 / A.1 entries omit map counts and payload lengths."""
    return b"".join(
        compact_size(kind) + compact_size(variant) + digest
        for kind, variant, digest in entries
    )


def header(expiry_height=EXPIRY_HEIGHT):
    """T.1: the four fixed-width common transaction fields."""
    return b"".join(
        le(value, 4)
        for value in (VERSION, VERSION_GROUP_ID, BRANCH_ID, expiry_height)
    )


def transaction(deltas=(), effects=(), auth=(), expiry_height=EXPIRY_HEIGHT):
    """T.1–T.3, txid, A.1, and the authorizing-data commitment."""
    vp = b"".join(
        compact_size(kind) + compact_size(variant) + le(value, 8, signed=True)
        for kind, variant, value in deltas
    )
    nodes = {
        "header": h(b"ZTxIdHeadersH_v7", header(expiry_height)),
        "value-pool-deltas": h(b"ZTxIdVPDeltaHash", vp),
        "effects-bundles": h(b"ZTxIdEffBnd_Hash", tagged(effects)),
        "auth-bundles": h(b"ZTxAuthBnd__Hash", tagged(auth)),
    }
    nodes["txid"] = h(
        b"ZcashTxHash_" + le(BRANCH_ID, 4),
        nodes["header"] + nodes["value-pool-deltas"] + nodes["effects-bundles"],
    )
    nodes["auth"] = h(
        b"ZTxAuthHash_" + le(BRANCH_ID, 4), nodes["auth-bundles"]
    )
    return nodes


def outpoint(byte, index):
    return repeat(byte) + le(index, 4)


def legacy_transparent_children(inputs, outputs):
    """T.3.0a–c: the three legacy transparent child digests."""
    return h(
        b"ZTxIdPrevoutHash", b"".join(prevout for prevout, _ in inputs)
    ) + h(b"ZTxIdSequencHash", b"".join(le(seq, 4) for _, seq in inputs)) + h(
        b"ZTxIdOutputsHash",
        b"".join(le(value, 8, signed=True) + vector(script) for value, script in outputs),
    )


def pq_coin(value, commitment, scheme=1):
    """Format-0 PQ output/spent coin encoding."""
    if len(commitment) != HASH_SIZE:
        raise ValueError("format-0 commitment must be 32 bytes")
    return le(value, 8, signed=True) + bytes([0, scheme]) + commitment


def pq_context(prevout, coin, sequence, index):
    """P.1–P.8: signature context for an input at its PQ-list index."""
    return b"ZTxPqSigContext_" + prevout + coin + le(sequence, 4) + le(index, 2)


def pq_effects_digest(inputs, outputs):
    """T.3.0d: separate count-prefixed PQ input and output lists."""
    return h(
        b"ZTxIdPqTrnspHash",
        compact_size(len(inputs))
        + b"".join(prevout + le(sequence, 4) for prevout, sequence in inputs)
        + compact_size(len(outputs)) + b"".join(outputs),
    )


def transparent_effects(inputs, outputs, lock_time=LOCK_TIME, *, pq_inputs=(), pq_outputs=()):
    """T.3.0: four child digests followed by lock time iff either input list is present."""
    return h(
        b"ZTxIdTranspaH_v7",
        legacy_transparent_children(inputs, outputs)
        + pq_effects_digest(pq_inputs, pq_outputs)
        + (le(lock_time, 4) if inputs or pq_inputs else b""),
    )


def pq_auth_digest(scripts):
    """A.1.0c: the PQ authorizing records without a count prefix."""
    return h(b"ZTxAuthPqTrnHash", b"".join(SIGHASH_INFO + vector(s) for s in scripts))


def transparent_auth(scripts, *, pq_scripts=()):
    """A.1.0: legacy authorizing records followed by the PQ child digest."""
    return h(
        b"ZTxAuthTransHash",
        b"".join(SIGHASH_INFO + vector(script) for script in scripts) + pq_auth_digest(pq_scripts),
    )


def sapling_spends(spends):
    """T.3.2a: each fixture spend gives (cv, nullifier, rk) fill bytes."""
    return sapling_spends_fields([tuple(repeat(b) for b in spend) for spend in spends])


def sapling_spends_fields(spends):
    """T.3.2a over explicit (cv, nullifier, rk) byte fields."""
    children = b""
    if spends:
        children = (
            h(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in spends))
            + h(b"ZTxIdSSpendNH_v6",
                 b"".join(cv + rk for cv, _, rk in spends))
        )
    return h(b"ZTxIdSSpendsHash", children)


def sapling_effects(spends, outputs):
    """T.3.2: outputs give (cv, cmu, ephemeral key, enc, out) fill bytes."""
    return sapling_effects_fields(
        [tuple(repeat(b) for b in spend) for spend in spends],
        [(repeat(cv), repeat(cmu), repeat(epk), repeat(enc, 580), repeat(out, 80))
         for cv, cmu, epk, enc, out in outputs],
    )


def sapling_effects_fields(spends, outputs):
    """T.3.2 over explicit spend and output byte fields."""
    children = b""
    if outputs:
        children = (
            h(b"ZTxIdSOutC__Hash",
                 b"".join(cmu + epk + enc[:52]
                         for _, cmu, epk, enc, _ in outputs))
            + h(b"ZTxIdSOutM__Hash",
                 b"".join(enc[52:564] for _, _, _, enc, _ in outputs))
            + h(b"ZTxIdSOutN__Hash",
                 b"".join(cv + enc[564:] + out
                         for cv, _, _, enc, out in outputs))
        )
    return h(
        b"ZTxIdSaplingH_v7",
        sapling_spends_fields(spends) + h(b"ZTxIdSOutputHash", children),
    )


def signature(byte):
    return SIGHASH_INFO + repeat(byte, SIGNATURE_SIZE)


def sapling_auth(spend_proofs, spend_sigs, output_proofs):
    """A.1.2: anchor iff spends, then proofs/signatures in their field order."""
    return h(
        b"ZTxAuthSapliH_v7",
        (repeat(0x33) if spend_proofs else b"")
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in spend_proofs)
        + b"".join(signature(byte) for byte in spend_sigs)
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in output_proofs)
        + signature(0xDD),
    )


def orchard_effects(count, flags=ORCHARD_FLAGS, ironwood=False):
    """T.3.3 / T.3.4 over repeated action() bytes from bytes/tests.rs."""
    action = (
        repeat(0x11), repeat(0x22), repeat(0x44), repeat(0x55),
        repeat(0x66), repeat(0x88, 580), repeat(0x99, 80),
    )
    return orchard_effects_fields([action] * count, flags, ironwood)


def orchard_effects_fields(actions, flags, ironwood=False):
    """T.3.3 / T.3.4 over explicit action byte fields."""
    domains = (
        (b"ZTxIdIronwd_Hash", b"ZTxIdIrnActCH_v6",
         b"ZTxIdIrnActMH_v6", b"ZTxIdIrnActNH_v6")
        if ironwood else
        (b"ZTxIdOrchardH_v7", b"ZTxIdOrcActCHash",
         b"ZTxIdOrcActMHash", b"ZTxIdOrcActNHash")
    )
    return h(
        domains[0],
        h(domains[1], b"".join(nf + cmx + epk + enc[:52]
                              for _, nf, _, cmx, epk, enc, _ in actions))
        + h(domains[2], b"".join(enc[52:564] for *_, enc, out in actions))
        + h(domains[3], b"".join(cv + rk + enc[564:] + out
                                for cv, _, rk, _, _, enc, out in actions))
        + bytes([flags]),
    )


def orchard_auth(spend_sigs, proof_byte=0xAA, ironwood=False):
    """A.1.3 / A.1.4: aggregated proof has no compactSize prefix in the hash."""
    proof_size = (
        ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * len(spend_sigs)
    )
    return h(
        b"ZTxAuthIrnwdHash" if ironwood else b"ZTxAuthOrchaH_v7",
        repeat(0x33)
        + repeat(proof_byte, proof_size)
        + b"".join(signature(byte) for byte in spend_sigs)
        + signature(0xCC),
    )


def coinbase(signals=(), deposits=((0, 31_250_000),)):
    """T.3.1, with the exact multi_signal_coinbase fixture inputs."""
    preimage = (
        le(123_456, 4) + le(312_500_000, 8) + compact_size(len(deposits))
        + b"".join(compact_size(lockbox) + le(value, 8) for lockbox, value in deposits)
        + vector(b"miner") + compact_size(len(signals))
        + b"".join(bytes(signal) for signal in signals)
    )
    if signals:
        preimage += repeat(0x7E, POLL_DIGEST_SIZE)
    return h(b"ZTxIdCoinbasHash", preimage)


def pq_spent_digest(coins):
    """S.4b: the spent PQ coins in input order, without a count prefix."""
    return h(b"ZTxPqSpentOutHsh", b"".join(coins))


def signature_vectors(txid, values, scripts, contexts, *, pq_coins=()):
    """S.1–S.7; txid is a raw digest, not display-byte-reversed hex."""
    amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
    scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
    nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
    common = b"\x00" + txid + amounts + scriptkeys + pq_spent_digest(pq_coins)
    for name, kind, context in contexts:
        preimage = common
        preimage += compact_size(kind) + compact_size(0) + context
        nodes[name] = h(b"ZcashSigHash_v7_", preimage)
    return nodes


def signature_contexts():
    """Exact S.3, S.4, and S.7 inputs from v7_signature_digest_vectors."""
    values = [1000, 2000]
    scripts = [bytes.fromhex("515253"), bytes.fromhex("76a914") + repeat(0xAB, 22)]
    inputs = [(outpoint(0x11, 3), 0x01020304), (outpoint(0x22, 0), 0xFFFFFFFF)]
    contexts = []
    for index, ((prevout, seq), value, script) in enumerate(zip(inputs, values, scripts)):
        context = prevout + le(value, 8, signed=True) + vector(script)
        context += le(seq, 4) + le(index, 2)
        contexts.append((f"transparent-{index}", 0, context))
    for kind, pool, operation in (
        (2, "sapling", "spend"), (3, "orchard", "action"), (4, "ironwood", "action")
    ):
        for index in range(2):
            contexts.append((f"{pool}-{operation}-{index}", kind, le(index, 2)))
        contexts.append((f"{pool}-binding", kind, b""))
    return values, scripts, inputs, contexts


def mixed_signature_txid():
    """Derive S.2 from fixed effect fields, without a Rust digest input."""
    payloads = dict(
        line.split("=", 1)
        for line in (Path(__file__).parent / "zip_0248_data/signature_effects.txt").read_text().splitlines()
    )

    def read_exact(stream, count):
        data = stream.read(count)
        if len(data) != count:
            raise ValueError("truncated signature fixture")
        return data

    def count(stream):
        marker = read_exact(stream, 1)[0]
        if marker < 0xFD:
            return marker
        return int.from_bytes(read_exact(stream, {0xFD: 2, 0xFE: 4, 0xFF: 8}[marker]), "little")

    def fields(stream, widths):
        return tuple(read_exact(stream, width) for width in widths)

    sapling = io.BytesIO(bytes.fromhex(payloads["sapling"]))
    spends = [fields(sapling, [32, 32, 32]) for _ in range(count(sapling))]
    outputs = [fields(sapling, [32, 32, 32, 580, 80]) for _ in range(count(sapling))]
    if sapling.read():
        raise ValueError("trailing Sapling fixture fields")
    _, _, inputs, _ = signature_contexts()
    effects = [
        (0, 0, transparent_effects(inputs, [(2500, b"")])),
        (2, 0, sapling_effects_fields(spends, outputs)),
    ]
    for name, kind in [("orchard", 3), ("ironwood", 4)]:
        stream = io.BytesIO(bytes.fromhex(payloads[name]))
        actions = [
            fields(stream, [32, 32, 32, 32, 32, 580, 80])
            for _ in range(count(stream))
        ]
        flags = read_exact(stream, 1)[0]
        if stream.read():
            raise ValueError(f"trailing {name} fixture fields")
        effects.append((kind, 0, orchard_effects_fields(actions, flags, kind == 4)))
    return transaction([(0, 0, -3000), (5, 0, -500)], effects)["txid"]


def mixed_pq_fixture():
    legacy_prevout = outpoint(0x11, 2)
    legacy_sequence = 3
    pq_inputs = [(outpoint(0x22, 4), 5), (outpoint(0x33, 6), 7)]
    pq_outputs = [pq_coin(7000, repeat(0x66))]
    pq_scripts = [b"\x51", b"\x51"]
    coins = [pq_coin(4000, repeat(0x44)), pq_coin(5000, repeat(0x55))]
    effects = transparent_effects(
        [(legacy_prevout, legacy_sequence)], [(4000, b"\x51")], 8,
        pq_inputs=pq_inputs, pq_outputs=pq_outputs,
    )
    auth = transparent_auth([b"\x51"], pq_scripts=pq_scripts)
    nodes = transaction(
        deltas=[(0, 0, 1000), (5, 0, -1000)],
        effects=[(0, 0, effects)], auth=[(0, 0, auth)],
    )
    legacy = legacy_prevout + le(3000, 8, signed=True) + vector(b"") + le(legacy_sequence, 4)
    contexts = [("legacy-signature", 0, legacy + le(0, 2))]
    for index, ((prevout, sequence), coin) in enumerate(zip(pq_inputs, coins)):
        context = pq_context(prevout, coin, sequence, index)
        contexts.append((f"pq-signature-{index}", 0, context))
    contexts.extend((f"binding-{kind}", kind, b"") for kind in (2, 3, 4))
    nodes.update(signature_vectors(nodes["txid"], [3000], [b""], contexts, pq_coins=coins))
    nodes.update({
        "effects": effects,
        "pq-effects": pq_effects_digest(pq_inputs, pq_outputs),
        "pq-auth": pq_auth_digest(pq_scripts),
        "pq-spent": pq_spent_digest(coins),
    })
    return nodes


def generate():
    fixtures = {"empty": transaction(), "fee": transaction([(5, 0, -10_000)])}

    def bundle(name, kind, delta, effects, auth=None):
        nodes = transaction(
            [(kind, 0, delta)],
            [(kind, 0, effects)],
            [] if auth is None else [(kind, 0, auth)],
        )
        nodes["effects-leaf"] = effects
        if auth is not None:
            nodes["auth-leaf"] = auth
        fixtures[name] = nodes

    transparent = transparent_effects([(outpoint(1, 2), 3)], [(1000, b"\x51\x52")])
    bundle("transparent", 0, -1000, transparent, transparent_auth([b"\x51"]))
    # The one-spend/one-output fixture puts 0x55 in cv and 0x66 in cmu;
    # the multi-element and directional fixtures use 0x66 in cv, 0x55 in cmu.
    spend = (0x11, 0x22, 0x44)
    output = (0x55, 0x66, 0x77, 0x88, 0x99)
    bundle("sapling", 2, -1, sapling_effects([spend], [output]),
           sapling_auth([0xAA], [0xBB], [0xCC]))
    fixtures["sapling"]["spends"] = sapling_spends([spend])
    for name, kind, ironwood in (("orchard", 3, False), ("ironwood", 4, True)):
        bundle(name, kind, -1, orchard_effects(1, ironwood=ironwood),
               orchard_auth([0xBB], ironwood=ironwood))
    bundle("coinbase", 1, COINBASE_DELTA, coinbase())
    bundle("coinbase-signals", 1, COINBASE_DELTA, coinbase([(2, 0x20), (9, 0x90)]))

    for name, kind, variant, delta, domain in (
        ("unknown-indexer", 99, 0, 500, b"test_unknown_efx"),
        ("unknown-keys", 99, 7, 5, b"test_supplied__"),
    ):
        fixtures[name] = transaction(
            [(kind, variant, delta)],
            [(kind, variant, h(domain, b"\x11"))],
            [(kind, variant, h(domain, b"\x22"))],
        )
    # Supplied digests are inputs to the envelope algorithm, not opaque-payload hashes
    # defined by ZIP 248. These domains reproduce the Rust tests' mock resolver.
    fixtures["multibyte-keys"] = transaction(
        [(300, 260, 5)],
        [(300, 260, h(b"test_effects_dgt", repeat(0xAA, 253)))],
        [(300, 260, h(b"test_auth_digest", repeat(0xBB, 253)))],
    )
    directional_output = (0x66, 0x55, 0x77, 0x88, 0x99)
    bundle("sapling-spend-only", 2, -1, sapling_effects([spend], []),
           sapling_auth([0xAA], [0xBB], []))
    bundle("sapling-output-only", 2, -1, sapling_effects([], [directional_output]),
           sapling_auth([], [], [0xCC]))
    # The fixed Rust inputs have invalid transparent delta signs and do not
    # balance. These are digest-preimage fixtures, not valid transactions.
    bundle("transparent-input-only", 0, -1000,
           transparent_effects([(outpoint(1, 2), 3)], []), transparent_auth([b"\x61"]))
    bundle("transparent-output-only", 0, 1000,
           transparent_effects([], [(1000, b"\x51")]))
    fixtures["multi-bundle"] = transaction(
        [(0, 0, -1000), (2, 0, -1), (3, 0, 1), (5, 0, -1)],
        [
            (0, 0, transparent_effects(
                [(outpoint(1, 2), 3), (outpoint(3, 4), 5)],
                [(1000, b"\x51"), (2000, b"\x52\x53")])),
            (2, 0, sapling_effects(
                [spend, (0x12, 0x23, 0x45)],
                [directional_output, (0x66, 0x56, 0x77, 0x88, 0x99)])),
            (3, 0, orchard_effects(2)),
        ],
        [
            (0, 0, transparent_auth([b"\x61\x62", b"\x63"])),
            (2, 0, sapling_auth([0xAA, 0xAB], [0xBB, 0xBC], [0xCC, 0xCD])),
            (3, 0, orchard_auth([0xBB, 0xBC], proof_byte=0)),
        ],
    )
    no_input_txid = transaction([(5, 0, -500)])["txid"]
    fixtures["signature-no-inputs"] = signature_vectors(
        no_input_txid, [], [],
        [("sapling-binding", 2, b""), ("ironwood-binding", 4, b"")],
    )
    # Encoding-only S.1–S.7 vectors: use a fully specified transparent-only
    # envelope instead of the Rust mixed fixture's proptest-generated S.2.
    # The shielded contexts below do not assert bundle existence or validity.
    values, scripts, inputs, contexts = signature_contexts()
    reference_txid = transaction(
        [(0, 0, -3000), (5, 0, -500)],
        [(0, 0, transparent_effects(inputs, [(2500, b"")]))],
    )["txid"]
    fixtures["signature-encoding"] = signature_vectors(
        reference_txid, values, scripts, contexts
    )
    fixtures["signature-mixed"] = signature_vectors(
        mixed_signature_txid(), values, scripts, contexts
    )
    # Null-prevout regression fixture: no deltas, outputs, shielded bundles,
    # or lock/expiry heights. Sapling binding has an empty S.7 context.
    null_prevout_effects = transparent_effects(
        [(outpoint(0, 0xFFFFFFFF), 0xFFFFFFFF)], []
    )
    null_prevout_txid = transaction(
        effects=[(0, 0, null_prevout_effects)], expiry_height=0
    )["txid"]
    fixtures["signature-null-prevout"] = signature_vectors(
        null_prevout_txid, [7000], [b""], [("sapling-binding", 2, b"")]
    )
    fixtures["pq-mixed"] = mixed_pq_fixture()
    return fixtures


# Literal expectations in transaction/tests.rs and transaction/bytes/tests.rs.
# The directional and multi-element Rust tests assemble preimages instead of
# spelling out hex literals; --json also prints their reproducible outputs.
EXPECTED = {
    "empty.txid": "ca28f981cd14137a251a52400739fe4c662dbdf0852250247d6b456a80e88e2d",
    "empty.auth": "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
    "fee.txid": "71c3c36f686cead588252a0c5dbf32acdd01616c283bb109c48ac22b08413afd",
    "transparent.effects-leaf": "02745bd587eb61c26a06dbabc36091862210ae2659a8c8baa1444d0b76dac389",
    "transparent.auth-leaf": "35d4b1a137e4450e4c0c80b3088e2c3faca8bfcbcbca380bb305898e7853b31c",
    "transparent.txid": "098e682563e073c55a8d8b789469e2afd4b1f6ac911d10eeca2abf4102c161bd",
    "transparent.auth": "33c94ced49250111183486755a69939f5f54189411efe54780252bccae38d8ef",
    "sapling.effects-leaf": "16a3caaed6dfd7632ded63cb25e46c1d03ee5ac04839e47c402097dbde20e063",
    "sapling.auth-leaf": "5a94a38f38984169af8bf7379e580376b76ad791917dc46fcc92c893d738aca6",
    "sapling.spends": "c1402185efee34caedd8e93cb2194686cd7b1e4373499257c7b8a74f85e5f381",
    "sapling.txid": "6b7f653b75ea0d30b80bd7d69a1d8b9c45b1f53edb12cfabb7f5fbaa98cf1686",
    "orchard.effects-leaf": "8e23f072161182cd7092de2a0946cc6a0f00fc6ba0b8e3aa8cb5cb69768bf082",
    "ironwood.effects-leaf": "03dd472b7bcb192019f7d53b7cea9441b41fb3addb703017671b41db790977b8",
    "orchard.auth-leaf": "8b1dd1f5eb913f7d065bea12e2e6fb55a0974286e0599b1cf1dccceaeb42cf66",
    "ironwood.auth-leaf": "83bd702b9532a4831b9d07b33efa6d7df6f9a0e34f188a89035d00a8c24f5a90",
    "orchard.txid": "fd3ebd36decb737a45afa4c221234618d796a277982c83df5fcd051fafd54593",
    "orchard.auth": "c0f0f4336438315147d809f5427ebb74cbb69f298290dd8129c5333d5cedf5d3",
    "ironwood.txid": "2517e8ad866a116c99d15ae171babfb1ecb846cad266437709ad9df380c2b4e2",
    "ironwood.auth": "4a68972f865bb49e23ee61b9e2e434659c90b1a5c46025589d3b853dee8fe849",
    "coinbase.effects-leaf": "a0adf893950e0417b36dad17b792cd277b290e26065ad23f4ef523d1b7321beb",
    "coinbase.txid": "f5d0128c92716087940475e5611efe517b0f8bbd7b93809f77019d1380fcf2bf",
    "coinbase-signals.effects-leaf": "bed6bf7ec7a7404d88b97e77e7851278dfefc6b0b46da8d5c325919f7c28e26f",
    "coinbase-signals.txid": "7cda79b51ecf513016ca1680dada98afbe7fb151a65fd04a55d81260fa7734a9",
    "unknown-indexer.txid": "811432ac87ce7a2955ea765dfc6cd81858cdc3686159d3b8250f49682fc829f9",
    "unknown-indexer.auth": "a3bb74806de98a7a2a73b14e3d02c55164b0ed3017f2732601632d4f747b96ab",
    "unknown-keys.txid": "6ff8de1074490f92c712e651d7e913c81500a9fec1c6cc53ec213cd747151b86",
    "unknown-keys.auth": "2d9cb8e72e95da46608d720e10abb4b22d08c39a05517102ab3ff0c9124b5f92",
}

# Python-generated outputs for the Rust preimage-only fixtures and for the
# encoding-only signature inputs. These are not additional Rust hex literals.
PREIMAGE_EXPECTED = {
    "multibyte-keys.txid": "2ca4201072b368808299cb46775fa2fbc7c69a86b8cfd2402169af3d53865c01",
    "multibyte-keys.auth": "50f733b4890dbd89fe07c651ea2664821738479c957ccf6cd581f16c7bc5e5f0",
    "sapling-spend-only.txid": "c648c6c0eec7b3a489d8ec2c174030872ee2d58390092e31f7b6ec3f258d5640",
    "sapling-spend-only.auth": "fd680164240aa43422d85b7a40e63ce20840bde6c5233379759afa7f7134e926",
    "sapling-output-only.txid": "79b7f61045c6ecbf77f8682f4150788d6d9963f1a1cb7b955676d2d501293afc",
    "sapling-output-only.auth": "57421a6ac6726d64b0d909f9bb55830b35af486e325f51563859996f591089df",
    "transparent-input-only.txid": "66d687248916d8a9deb7a19bc478f705da62c3a77dbb7187782afdb39936f97c",
    "transparent-input-only.auth": "8106bb90e40616e6ca18151ed6bcbb92cf49820f15f43dfc8c90ac8cb5291d79",
    "transparent-output-only.txid": "fba8b55c85faf8c81257e63f5c69cc828fff838be6ebfa72a6577f5341540b7d",
    "transparent-output-only.auth": "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
    "multi-bundle.txid": "a753c98c50349b314852b6bc12022a2dbcef644d76589c13cb5dd9fe121dde96",
    "multi-bundle.auth": "a3f85c2482b9673d6857f458486c6428ce0b7c3255a00e13509f055ff2ae05c6",
    "signature-no-inputs.sapling-binding": "1ccf150153347744103f725636da7338d8f192ffc50e4960ce43ac27ed773da9",
    "signature-no-inputs.ironwood-binding": "2912f25525246d1979324925df359715847df813131720ebe9cc57550ae9748c",
    "signature-encoding.transparent-0": "79d845a56c8d792627920877cfbabdd2f266a4ef9d3365139b0532cd8123c4fc",
    "signature-encoding.transparent-1": "5381818ddf5560ecdaa76d3a7f9e1f0e1513afc575be51d2340fb3c8ee00271e",
    "signature-encoding.sapling-spend-0": "00fdd8380d8003614883b7e4e841d0de3ba0c4989cfb4752b0593f96892e5be8",
    "signature-encoding.sapling-spend-1": "a0beb2e0b6e338d45cbb74af41b951d9bcc748b032e78878f6f1e84dba6acdfb",
    "signature-encoding.sapling-binding": "8d0b3fcc1b7846d456fff20408fdc2b88962ac8ed2a49becabc5d20474d62962",
    "signature-encoding.orchard-action-0": "37afcdb0924436efcc288192acfc3ce6f28b6bfbd75ce44aa66f281a2472a379",
    "signature-encoding.orchard-action-1": "a3d011a0b2521de6addd9131165aed3e7ff6bae921e94d95ca8b96783f4c52b1",
    "signature-encoding.orchard-binding": "f98eb72b35c277385934a2c2386e4ab9b229e99ce2f55fe42b6acf69d1f1a0bb",
    "signature-encoding.ironwood-action-0": "608fffb99d6169fee366a397f4d5f6297024f1516f814628b1adee3d5b19d560",
    "signature-encoding.ironwood-action-1": "0a5e7405a19f54354d0194df4bba54f8db2363a21de11846ae6431156814176f",
    "signature-encoding.ironwood-binding": "406c7c3ac46bde3ecb2b1874e94ce8d09e17dd6153d46240cb663b7b1d885efd",
}

# Existing Rust S.1–S.7 expectations, checked using the mixed fixture's S.2 input.
SIGNATURE_EXPECTED = {
    "transparent-0": "4764145b706b30864dd50f4e1765f0aad9852b122ad6e5f03b85297ff7957874",
    "transparent-1": "50e20fdcee7de24c12be929321a33c50795edcbd232619637bfc532d69526fbd",
    "sapling-spend-0": "1f7437df41e235a2136e3638fd6817651c5ebc3fc2e0c00e390e36fc96e822c5",
    "sapling-spend-1": "4687b9803e6b36a0560d60b22632c986149d1b4b58f436ed63c1b1e2c9f113e5",
    "sapling-binding": "e6dab7f5796da49e8c72c8de49a87b277323cb4999d3eae5d1c5fec8c184904e",
    "orchard-action-0": "f5fb612da7edd86bca665eb3df1b30aaea3a27cfc4f56820d79c98a32edd2aee",
    "orchard-action-1": "27e735df23010b27692d9467d5440e59bc3988064aa1a61f6e02892193b93e14",
    "orchard-binding": "47a7bc8a8d925f28df5350e9767a43984d93376251e576c5fbdb63d2196346a4",
    "ironwood-action-0": "c77cef015856fe63473e9168d8307072a201990a15d4ab6f69d9b11ce17e69d8",
    "ironwood-action-1": "c2dca998557fbc7db72d1aabf6e8dd78bd449626b6ee995c941548a4304b3d23",
    "ironwood-binding": "d69a2c894156f180c5d9ab9475b3d42cfb7051a388b6bbf451f44a2907dfa7b0",
}

# Existing sighash.rs context_tests::v7_null_prevout_commits_input_amounts_and_scripts
# expectations; S.2 is recomputed from the explicit envelope, not supplied.
NULL_PREVOUT_EXPECTED = {
    "signature-null-prevout.txid-input": "76bc33b5d38b73b75361ecdb65233b78cb0a48e6c4a375d640f1006b7f61810e",
    "signature-null-prevout.amounts": "159131ef4b3c5ecf0a3af9e77cf3413e82d1a8c7316456f76c31228a382420b6",
    "signature-null-prevout.scriptpubkeys": "7483749f88de7959e1b406eb5064410a2324b83bf1f51d17e1cb7e8b5c3038de",
    "signature-null-prevout.sapling-binding": "2a9226b7f4b0463c428e684bf3a496ed6b30652abaa0ca3536fda5b0be7d0519",
}


PQ_EXPECTED = {
    "pq-mixed.txid": "3ce27c35d8907ed6ff76275e03cfba3bcc04c4d95124132e4019af0918a6461c",
    "pq-mixed.auth": "5626ef992f44cfeeae353f0af2031bd467404ef4a68ad2c068405aa5980660ff",
    "pq-mixed.pq-effects": "95f4efb4c51aad36f242d30f968f0f7205639f77ce7836461afef7ce0e3fc82d",
    "pq-mixed.pq-auth": "1adbdf3938ba6728490f9dd90a39cac4f2eeeb8c0428fc234fb282885a12a856",
    "pq-mixed.pq-spent": "37b038035a4e42df04350d34ce4a6bfd005961d3e3501e711fde92e48d0bc1bc",
    "pq-mixed.legacy-signature": "f495cded1a21fb15d971895f57d5db71a5b76f30ddca5a9f433bb9d630d5ffed",
    "pq-mixed.pq-signature-0": "a9821c489c4e78849a19eb6cb34f4aec178bcf76b6775ed683cb1d1ca5a9b1b2",
    "pq-mixed.pq-signature-1": "9095fdc01bfc6803e316ba99d4770d04ff1e219569ad94f55562aad8834b4a2d",
    "pq-mixed.binding-2": "442d7f25ec859854d3aa0514f331e8c833ec1b81c6e462c304a3dacba94b6a1e",
    "pq-mixed.binding-3": "17d23830ccd7d9a0fe2d40416528f94b544feecac4a1bb0a706a05837125f1b8",
    "pq-mixed.binding-4": "13789217458616f6d6b497fc5370ebeab07ed603d180542d6b8eccc9edcbc3bb",
}


def check_expected(generated, expected):
    for name, wanted in expected.items():
        actual = generated[name]
        if actual != wanted:
            raise ValueError(f"{name}: expected {wanted}, generated {actual}")


def signature_fixture(txid_hex):
    """Diagnostic S.2 override; malformed inputs are rejected before hashing."""
    txid = bytes.fromhex(txid_hex)
    if len(txid) != HASH_SIZE:
        raise ValueError("signature txid must be exactly 32 bytes")
    values, scripts, _, contexts = signature_contexts()
    return signature_vectors(txid, values, scripts, contexts)


def checked_nodes(fixtures):
    """Check frozen answers without inspecting any consumer's source files."""
    expected = {
        **EXPECTED,
        **PREIMAGE_EXPECTED,
        **NULL_PREVOUT_EXPECTED,
        **PQ_EXPECTED,
        **{f"signature-mixed.{name}": digest
           for name, digest in SIGNATURE_EXPECTED.items()},
    }
    nodes = {
        f"{fixture}.{node}": digest
        for fixture, nodes in fixtures.items() for node, digest in nodes.items()
    }
    generated = {name: digest.hex() for name, digest in nodes.items()}
    check_expected(generated, expected)
    for name, digest in nodes.items():
        if not isinstance(digest, Digest):
            raise ValueError(f"{name}: missing digest preimage")
    return [
        {
            "name": name,
            "digest": bytes(digest),
            "personalization": digest.personalization,
            "preimage": digest.preimage,
        }
        for name, digest in sorted(nodes.items())
    ]


def main():
    args = render_args()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248",
        (
            ("name", "&'static str"),
            ("digest", "[u8; 32]"),
            ("personalization", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("preimage", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
        ),
        checked_nodes(generate()),
    )


if __name__ == "__main__":
    main()
