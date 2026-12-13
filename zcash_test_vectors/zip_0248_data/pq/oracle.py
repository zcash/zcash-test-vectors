#!/usr/bin/env python3
"""An independent ZIP 248 oracle for the v7 transaction vectors.

It parses v7 transaction bytes and computes the txid, the authorizing data commitment,
and every variant 0 signature digest, following the ZIP 248 text, plus the post-quantum
input and output lists this implementation adds to the transparent bundle. It also checks
that each vector is shaped like a transaction consensus could accept: its value pool
deltas balance and match its transparent values, its NSM delta (ZIP 233) is not
positive, and a coinbase transaction spends from no pool.

The envelope vectors are transactions that the typed layer rejects but whose txid and
authorizing data commitment are still defined: some lack authorizing data, some have
signatures of other sighash variants, and some an unknown consensus branch ID. The
oracle checks only those two digests for them, hashing every `sighashInfo` as given.

Standard library only. See README.md for how the vectors are generated and checked.
"""

import hashlib
import re
import struct
import sys


def H(person, data=b""):
    assert len(person) == 16, person
    return hashlib.blake2b(data, digest_size=32, person=person).digest()


def cs(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class R:
    def __init__(self, b):
        self.b = b
        self.i = 0

    def take(self, n):
        assert self.i + n <= len(self.b), "truncated"
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i64(self):
        return struct.unpack("<q", self.take(8))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def cs(self):
        f = self.u8()
        if f < 253:
            return f
        if f == 253:
            n = self.u16()
            assert n >= 253
            return n
        if f == 254:
            n = self.u32()
            assert n >= 0x10000
            return n
        n = self.u64()
        assert n >= 0x100000000
        return n

    def done(self):
        assert self.i == len(self.b), "trailing bytes"


def parse(tx):
    r = R(tx)
    header = r.take(16)
    hdr, vgid, branch, expiry = struct.unpack("<IIII", header)
    assert hdr == 0x80000007, hex(hdr)
    deltas = [(r.cs(), r.cs(), r.i64()) for _ in range(r.cs())]
    effects = []
    for _ in range(r.cs()):
        t, v, n = r.cs(), r.cs(), r.cs()
        effects.append((t, v, r.take(n)))
    auths = []
    for _ in range(r.cs()):
        t, v, n = r.cs(), r.cs(), r.cs()
        auths.append((t, v, r.take(n)))
    r.done()
    return header, branch, deltas, effects, auths


# ---- effecting data ----

PQ_OUTPUT_FORMATS = {0: {1}}  # format 0, scheme 1 (Bonsai)


def transparent_effects(payload):
    """Parses the transparent effecting data: the legacy inputs and outputs, the
    post-quantum (PQ) inputs and outputs, then the lock time. Returns the legacy inputs
    and outputs, the PQ inputs and outputs, the bytes from the PQ input count to the last
    PQ output, and the lock time bytes (empty when absent)."""
    r = R(payload)
    inputs = [(r.take(36), r.u32()) for _ in range(r.cs())]
    outputs = []
    for _ in range(r.cs()):
        value = r.take(8)
        script = r.take(r.cs())
        outputs.append(value + cs(len(script)) + script)
    pq_start = r.i
    pq_inputs = [(r.take(36), r.u32()) for _ in range(r.cs())]
    pq_outputs = []
    for _ in range(r.cs()):
        value, fmt, scheme, commitment = r.i64(), r.u8(), r.u8(), r.take(32)
        assert 0 <= value <= 21_000_000 * 100_000_000, "PQ output value"
        assert scheme in PQ_OUTPUT_FORMATS.get(fmt, ()), "undefined PQ format or scheme"
        pq_outputs.append((value, fmt, scheme, commitment))
    pq_bytes = payload[pq_start:r.i]
    # lock_time follows the PQ lists, and is present iff there is a legacy or PQ input.
    lock_time = r.take(4) if inputs or pq_inputs else b""
    r.done()
    assert inputs or outputs or pq_inputs or pq_outputs, "an empty transparent entry"
    return inputs, outputs, pq_inputs, pq_outputs, pq_bytes, lock_time


def transparent_effects_digest(payload):
    inputs, outputs, _, _, pq_bytes, lock_time = transparent_effects(payload)
    prevouts = H(b"ZTxIdPrevoutHash", b"".join(p for p, _ in inputs))
    sequence = H(b"ZTxIdSequencHash", b"".join(struct.pack("<I", s) for _, s in inputs))
    outs = H(b"ZTxIdOutputsHash", b"".join(outputs))
    pq = H(b"ZTxIdPqTrnspHash", pq_bytes)
    return H(b"ZTxIdTranspaH_v7", prevouts + sequence + outs + pq + lock_time)


MAX_MONEY = 21_000_000 * 100_000_000
# The Lockbox Identifier Registry: DEFERRED_POOL (ZIP 2001) and FDLDF_POOL (ZIP 1018).
ASSIGNED_LOCKBOX_IDS = {0, 1}


def coinbase_effects(payload):
    """Returns the height, subsidy, lockbox deposits as (lockboxId, value) pairs, miner
    data, miner signals, and poll digest of a coinbase payload."""
    r = R(payload)
    height = r.u32()
    subsidy = r.u64()
    deposits = [(r.cs(), r.u64()) for _ in range(r.cs())]
    data = r.take(r.cs())
    signals = r.take(2 * r.cs())
    poll = r.take(16) if signals else b""
    r.done()
    return height, subsidy, deposits, data, signals, poll


def check_coinbase_effects(payload):
    """Checks the rules of the coinbase effecting data, and the registry rule. Returns
    the subsidy and the total of the lockbox deposits."""
    height, subsidy, deposits, data, signals, _ = coinbase_effects(payload)
    assert height >= 1 and len(data) <= 94
    ids = [i for i, _ in deposits]
    assert all(ids[i] < ids[i + 1] for i in range(len(ids) - 1)), "unordered lockbox deposits"
    assert all(1 <= v <= MAX_MONEY for _, v in deposits), "lockbox deposit out of range"
    deposited = sum(v for _, v in deposits)
    assert deposited <= subsidy, "lockbox deposits exceed the subsidy"
    assert set(ids) <= ASSIGNED_LOCKBOX_IDS, "an unassigned lockbox identifier"
    codes = signals[0::2]
    assert all(codes[i] < codes[i + 1] for i in range(len(codes) - 1))
    return subsidy, deposited


def coinbase_effects_digest(payload):
    height, subsidy, deposits, data, signals, poll = coinbase_effects(payload)
    preimage = (struct.pack("<I", height) + struct.pack("<Q", subsidy)
                + cs(len(deposits)) + b"".join(cs(i) + struct.pack("<Q", v) for i, v in deposits)
                + cs(len(data)) + data + cs(len(signals) // 2) + signals + poll)
    return H(b"ZTxIdCoinbasHash", preimage)


def sapling_effects(payload):
    r = R(payload)
    spends = [(r.take(32), r.take(32), r.take(32)) for _ in range(r.cs())]
    outputs = [(r.take(32), r.take(32), r.take(32), r.take(580), r.take(80)) for _ in range(r.cs())]
    r.done()
    assert spends or outputs
    return spends, outputs


def sapling_effects_digest(payload):
    spends, outputs = sapling_effects(payload)
    if spends:
        compact = H(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in spends))
        noncompact = H(b"ZTxIdSSpendNH_v6", b"".join(cv + rk for cv, _, rk in spends))
        spends_digest = H(b"ZTxIdSSpendsHash", compact + noncompact)
    else:
        spends_digest = H(b"ZTxIdSSpendsHash")
    if outputs:
        c = H(b"ZTxIdSOutC__Hash", b"".join(cmu + epk + enc[:52] for _, cmu, epk, enc, _ in outputs))
        m = H(b"ZTxIdSOutM__Hash", b"".join(enc[52:564] for _, _, _, enc, _ in outputs))
        n = H(b"ZTxIdSOutN__Hash", b"".join(cv + enc[564:] + out for cv, _, _, enc, out in outputs))
        outputs_digest = H(b"ZTxIdSOutputHash", c + m + n)
    else:
        outputs_digest = H(b"ZTxIdSOutputHash")
    return H(b"ZTxIdSaplingH_v7", spends_digest + outputs_digest)


ORCHARD_PERSON = {
    3: (b"ZTxIdOrchardH_v7", b"ZTxIdOrcActCHash", b"ZTxIdOrcActMHash", b"ZTxIdOrcActNHash",
        b"ZTxAuthOrchaH_v7"),
    4: (b"ZTxIdIronwd_Hash", b"ZTxIdIrnActCH_v6", b"ZTxIdIrnActMH_v6", b"ZTxIdIrnActNH_v6",
        b"ZTxAuthIrnwdHash"),
}


def orchard_effects(payload):
    r = R(payload)
    actions = [(r.take(32), r.take(32), r.take(32), r.take(32), r.take(32), r.take(580), r.take(80))
               for _ in range(r.cs())]
    assert actions
    flags = r.take(1)
    r.done()
    return actions, flags


def orchard_effects_digest(t, payload):
    root, pc, pm, pn, _ = ORCHARD_PERSON[t]
    actions, flags = orchard_effects(payload)
    c = H(pc, b"".join(nf + cmx + epk + enc[:52] for _, nf, _, cmx, epk, enc, _ in actions))
    m = H(pm, b"".join(enc[52:564] for *_, enc, _ in actions))
    n = H(pn, b"".join(cv + rk + enc[564:] + out for cv, _, rk, _, _, enc, out in actions))
    return H(root, c + m + n + flags)


# ---- authorizing data ----

def sighash_info(r, variant0_only):
    """Reads a sighashInfo field and returns its field encoding."""
    info = r.take(r.cs())
    assert info, "a sighashInfo starts with its sighash variant"
    assert not variant0_only or info == b"\x00", info
    return cs(len(info)) + info


def signature_field(r, variant0_only):
    return sighash_info(r, variant0_only) + r.take(64)


def transparent_auth_digest(payload, counts, variant0_only):
    """`counts` is the number of legacy inputs and of PQ inputs, whose authorizing data
    follow each other in that order."""
    r = R(payload)

    def inputs(n):
        parts = []
        for _ in range(n):
            info = sighash_info(r, variant0_only)
            script = r.take(r.cs())
            parts.append(info + cs(len(script)) + script)
        return b"".join(parts)

    legacy, pq = inputs(counts[0]), inputs(counts[1])
    r.done()
    return H(b"ZTxAuthTransHash", legacy + H(b"ZTxAuthPqTrnHash", pq))


def sapling_auth_digest(payload, n_spends, n_outputs, variant0_only):
    r = R(payload)
    anchor = r.take(32) if n_spends else b""
    spend_proofs = r.take(192 * n_spends)
    spend_sigs = b"".join(signature_field(r, variant0_only) for _ in range(n_spends))
    output_proofs = r.take(192 * n_outputs)
    binding = signature_field(r, variant0_only)
    r.done()
    return H(b"ZTxAuthSapliH_v7", anchor + spend_proofs + spend_sigs + output_proofs + binding)


def orchard_auth_digest(t, payload, n_actions, variant0_only):
    r = R(payload)
    anchor = r.take(32)
    proofs = r.take(r.cs())
    assert len(proofs) == 2720 + 2272 * n_actions
    sigs = b"".join(signature_field(r, variant0_only) for _ in range(n_actions))
    binding = signature_field(r, variant0_only)
    r.done()
    return H(ORCHARD_PERSON[t][4], anchor + proofs + sigs + binding)


def digests(tx, variant0_only=True):
    """Computes the txid and authorizing data commitment of `tx`.

    With `variant0_only`, every sighashInfo must select sighash variant 0, as in a
    transaction that the typed layer accepts.
    """
    header, branch, deltas, effects, auths = parse(tx)
    bp = struct.pack("<I", branch)
    header_digest = H(b"ZTxIdHeadersH_v7", header)
    vpd = H(b"ZTxIdVPDeltaHash", b"".join(cs(t) + cs(v) + struct.pack("<q", x) for t, v, x in deltas))
    counts = {}
    eff = b""
    for t, v, payload in effects:
        assert v == 0
        if t == 0:
            d = transparent_effects_digest(payload)
            inputs, _, pq_inputs, _, _, _ = transparent_effects(payload)
            counts[0] = (len(inputs), len(pq_inputs))
        elif t == 1:
            d = coinbase_effects_digest(payload)
        elif t == 2:
            d = sapling_effects_digest(payload)
            s, o = sapling_effects(payload)
            counts[2] = (len(s), len(o))
        else:
            d = orchard_effects_digest(t, payload)
            counts[t] = len(orchard_effects(payload)[0])
        eff += cs(t) + cs(v) + d
    txid = H(b"ZcashTxHash_" + bp, header_digest + vpd + H(b"ZTxIdEffBnd_Hash", eff))
    auth = b""
    for t, v, payload in auths:
        if t == 0:
            d = transparent_auth_digest(payload, counts[0], variant0_only)
        elif t == 2:
            d = sapling_auth_digest(payload, *counts[2], variant0_only)
        else:
            d = orchard_auth_digest(t, payload, counts[t], variant0_only)
        auth += cs(t) + cs(v) + d
    auth_digest = H(b"ZTxAuthHash_" + bp, H(b"ZTxAuthBnd__Hash", auth))
    return txid, auth_digest, dict(effects=effects, counts=counts)


def pq_coin(value, fmt, scheme, commitment):
    """A PQ coin as S.4b and the PQ signature context take it: 42 bytes."""
    return struct.pack("<q", value) + bytes([fmt, scheme]) + commitment


def transparent_context(prevout, seq, amount, script, i):
    """S.7 for the legacy transparent input at position `i`."""
    return (prevout + struct.pack("<q", amount) + cs(len(script)) + script
            + struct.pack("<I", seq) + struct.pack("<H", i))


def pq_signature_digests(tx, amounts, scripts, pq_spent):
    """The digest each PQ input signs. `amounts` and `scripts` describe the coins the
    legacy inputs spend, and `pq_spent` the PQ coins the PQ inputs spend, each as
    (value, format, scheme, commitment), in input order. A PQ input signs in the
    transparent bundle (0, 0), with a context that starts with the PQ signature tag and
    holds only its own coin: S.4b commits to all of them."""
    txid, _, info = digests(tx)
    payloads = dict((t, p) for t, _, p in info["effects"])
    inputs, _, pq_inputs, _, _, _ = transparent_effects(payloads[0])
    assert len(amounts) == len(scripts) == len(inputs)
    assert len(pq_spent) == len(pq_inputs)
    out = []
    for i, ((prevout, seq), spent) in enumerate(zip(pq_inputs, pq_spent)):
        context = (b"ZTxPqSigContext_" + prevout + pq_coin(*spent)
                   + struct.pack("<I", seq) + struct.pack("<H", i))
        out.append(signature_digest(txid, amounts, scripts, pq_spent, 0, 0, context))
    return out


def legacy_signature_digests(tx, amounts, scripts, pq_spent):
    """The digest each legacy transparent input signs, with the coins described as for
    `pq_signature_digests`."""
    txid, _, info = digests(tx)
    payloads = dict((t, p) for t, _, p in info["effects"])
    inputs, _, pq_inputs, _, _, _ = transparent_effects(payloads[0])
    assert len(amounts) == len(scripts) == len(inputs)
    assert len(pq_spent) == len(pq_inputs)
    return [
        signature_digest(txid, amounts, scripts, pq_spent, 0, 0,
                         transparent_context(prevout, seq, amounts[i], scripts[i], i))
        for i, (prevout, seq) in enumerate(inputs)
    ]


def signature_digest(txid, amounts, scripts, pq_spent, t, v, context):
    """S.1 to S.7. S.4b, `pq_spent_outputs_digest`, follows S.4 and commits every
    signature to the PQ coins spent; with no PQ inputs it hashes nothing."""
    amounts_digest = H(b"ZTxTrAmountsHash", b"".join(struct.pack("<q", a) for a in amounts))
    scripts_digest = H(b"ZTxTrScriptsHash", b"".join(cs(len(s)) + s for s in scripts))
    pq_spent_digest = H(b"ZTxPqSpentOutHsh", b"".join(pq_coin(*c) for c in pq_spent))
    return H(b"ZcashSigHash_v7_", b"\x00" + txid + amounts_digest + scripts_digest
             + pq_spent_digest + cs(t) + cs(v) + context)


NSM_BUNDLE_TYPE = 6


def check_plausible(tx, amounts):
    """Checks the consensus rules a vector should satisfy beyond its encoding."""
    _, _, deltas, effects, _ = parse(tx)
    delta = {t: x for t, _, x in deltas}
    payloads = {t: p for t, _, p in effects}
    assert delta.get(NSM_BUNDLE_TYPE, 0) <= 0, "a positive NSM delta"
    assert sum(delta.values()) == 0, ("deltas do not balance", delta)
    inputs, outputs, pq_inputs, pq_outputs, _, _ = (
        transparent_effects(payloads[0]) if 0 in payloads else ([], [], [], [], b"", b""))
    # These vectors spend no PQ coins, whose values the vector format does not carry.
    assert not pq_inputs, "a PQ input"
    output_values = (sum(struct.unpack("<q", out[:8])[0] for out in outputs)
                     + sum(value for value, *_ in pq_outputs))
    assert delta.get(0, 0) == sum(amounts) - output_values, "transparent delta"
    if 1 in payloads:
        subsidy, deposited = check_coinbase_effects(payloads[1])
        assert not inputs, "a coinbase transaction has transparent inputs"
        fees = delta.get(5, 0)
        assert fees >= 0, "a coinbase transaction pays a fee"
        # The subsidy less the lockbox deposits and the ZIP 235 contribution, 60% of fees.
        assert delta.get(1, 0) == subsidy - deposited - fees * 6 // 10, "coinbase delta"
        if 2 in payloads:
            assert not sapling_effects(payloads[2])[0], "a coinbase transaction spends Sapling"
        for t in (3, 4):
            if t in payloads:
                assert orchard_effects(payloads[t])[1][0] & 1 == 0, "coinbase enables spends"
    else:
        assert delta.get(5, 0) <= 0, "a non-coinbase transaction collects a fee"


def check_vector(vector):
    """Checks one vector, and returns the number of signature digests checked."""
    tx = bytes.fromhex(vector["tx"])
    amounts, scripts = vector["amounts"], vector["scripts"]
    check_plausible(tx, amounts)
    txid, auth, info = digests(tx)
    assert txid.hex() == vector["txid"], ("txid", txid.hex(), vector["txid"])
    assert auth.hex() == vector["auth"], ("auth", auth.hex(), vector["auth"])
    payloads = dict((t, p) for t, _, p in info["effects"])
    inputs = transparent_effects(payloads[0])[0] if 0 in payloads else []
    for label, got in vector["sigs"]:
        sig = label.split(" ")
        if sig[0] == "t":
            i = int(sig[1])
            prevout, seq = inputs[i]
            context = transparent_context(prevout, seq, amounts[i], scripts[i], i)
            # `check_plausible` refused PQ inputs, so S.4b hashes no coins.
            expected = signature_digest(txid, amounts, scripts, [], 0, 0, context)
        else:
            t = int(sig[1])
            context = b"" if sig[2] == "b" else struct.pack("<H", int(sig[2]))
            expected = signature_digest(txid, amounts, scripts, [], t, 0, context)
        assert expected.hex() == got, ("sig", label, expected.hex())
    return len(vector["sigs"])


def check_envelope_vector(vector):
    """Checks the txid and authorizing data commitment of one envelope vector."""
    txid, auth, _ = digests(bytes.fromhex(vector["tx"]), variant0_only=False)
    assert txid.hex() == vector["txid"], ("txid", txid.hex(), vector["txid"])
    assert auth.hex() == vector["auth"], ("auth", auth.hex(), vector["auth"])


def vectors_from_dump(text):
    """Reads the vectors that the Rust test `dump_vectors_for_oracle` writes."""
    vectors = []
    for block in text.split("END\n"):
        if not block.strip():
            continue
        fields = {}
        sigs = []
        for line in block.strip().split("\n"):
            key, rest = (line.split(" ", 1) + [""])[:2]
            if key == "SIG":
                label, digest = rest.rsplit(" ", 1)
                sigs.append((label, digest))
            else:
                fields[key] = rest
        vectors.append(dict(
            tx=fields["TX"],
            amounts=[int(a) for a in fields["AMOUNTS"].split(",") if a],
            scripts=[bytes.fromhex(s) for s in fields["SCRIPTS"].split(",") if fields["SCRIPTS"]],
            txid=fields["TXID"],
            auth=fields["AUTH"],
            sigs=sigs,
        ))
    return vectors


def vectors_from_rust(text):
    """Reads the frozen vectors of `vectors.rs`, as written or as rustfmt lays them out."""
    vectors = []
    for body in re.findall(r"TestVector \{(.*?)\n    \},", text, re.S):
        tx = re.search(r"tx: (?:concat!\((.*?)\)|(\"[0-9a-f]*\"))", body, re.S)
        amounts = re.search(r"amounts: &\[(.*?)\]", body, re.S).group(1)
        scripts = re.search(r"script_pubkeys: &\[(.*?)\]", body, re.S).group(1)
        vectors.append(dict(
            tx="".join(re.findall(r'"([0-9a-f]*)"', tx.group(1) or tx.group(2))),
            amounts=[int(a) for a in re.findall(r"\d+", amounts)],
            scripts=[bytes.fromhex(s) for s in re.findall(r'"([0-9a-f]*)"', scripts)],
            txid=re.search(r'txid: "([0-9a-f]+)"', body).group(1),
            auth=re.search(r'auth_digest: "([0-9a-f]+)"', body).group(1),
            sigs=re.findall(r'\(\s*"([^"]+)",\s*"([0-9a-f]+)",?\s*\)', body),
        ))
    return vectors


def envelope_vectors_from_rust(text):
    """Reads the vectors of `envelope_vectors.rs`."""
    vectors = []
    for body in re.findall(r"\n    EnvelopeVector \{(.*?)\n    \},", text, re.S):
        tx = re.search(r"tx: (?:concat!\((.*?)\)|(\"[0-9a-f]*\"))", body, re.S)
        vectors.append(dict(
            scenario=re.search(r'scenario: "([^"]+)"', body).group(1),
            tx="".join(re.findall(r'"([0-9a-f]*)"', tx.group(1) or tx.group(2))),
            txid=re.search(r'txid: "([0-9a-f]+)"', body).group(1),
            auth=re.search(r'auth_digest: "([0-9a-f]+)"', body).group(1),
        ))
    return vectors


def read_vectors(path):
    """Reads the vectors of a dump, or of `vectors.rs` if `path` names a Rust file."""
    with open(path) as f:
        text = f.read()
    return vectors_from_rust(text) if path.endswith(".rs") else vectors_from_dump(text)


USAGE = """usage: oracle.py <vector dump | vectors.rs> [envelope_vectors.rs]
       oracle.py --envelope-digests <transaction hex>"""


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "--envelope-digests":
        txid, auth, _ = digests(bytes.fromhex(argv[1]), variant0_only=False)
        print(f"txid {txid.hex()}")
        print(f"auth_digest {auth.hex()}")
        return
    if len(argv) not in (1, 2):
        sys.exit(USAGE)
    vectors = read_vectors(argv[0])
    checked = sum(check_vector(v) for v in vectors)
    print(f"checked {len(vectors)} vectors and {checked} signature digests")
    if len(argv) == 2:
        with open(argv[1]) as f:
            envelope_vectors = envelope_vectors_from_rust(f.read())
        for vector in envelope_vectors:
            check_envelope_vector(vector)
        print(f"checked {len(envelope_vectors)} envelope vectors")


if __name__ == "__main__":
    main()
