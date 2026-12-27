#!/usr/bin/env python3
"""PQ rejection stages and boundary controls for ZIPs 248 and 273.

Each row supplies a complete v7 transaction and the one PQ coin it spends.
See zip_0248_pq.md for the validation context and the signature fixture.
"""

from hashlib import blake2b
from pathlib import Path
import struct

from .output import render_args, render_tv
from .rand import Rand
from .transaction import MAX_MONEY, OutPoint, Script
from .zip_0248_invalid import Raw
from .zip_0248_tx import TRANSPARENT, PqInput, PqOutput, TransactionV7, TransparentBundle

REFERENCE = Path(__file__).with_name("zip_0248_pq_budget.txt")


def large_push(data):
    if not 256 <= len(data) <= 65535:
        raise ValueError("expected a two-byte push length")
    return b"\x4d" + struct.pack("<H", len(data)) + data


def padded_body(extra):
    # Drop nineteen 520-byte literals and a short one. Leave only OP_TRUE.
    tail = bytes(41 + extra)
    return (large_push(bytes(520)) + b"\x75") * 19 + bytes([len(tail)]) + tail + b"\x75\x51"


def budget_body(public_key):
    # Twenty required checks, then one optional signature. Discard its
    # result (empty is false) and leave true. Both cases sign the same txid.
    key = b"\x28" + public_key
    return (key + b"\xbb") * 20 + key + b"\xba\x75\x51"


def spend(body=b"\x51", arguments=b"", info=b"\x00", amount=1_000_000, value=750_000):
    rand = Rand(bytes)
    coin = PqInput(rand, amount, info)
    coin.prevout = OutPoint.from_components(bytes(range(32)), 0)
    coin.nSequence = 0xffffffff
    coin.coin.commitment = blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest()
    # OP_TRUE as a one-byte body must itself be pushed as data.
    push_body = b"\x01\x51" if body == b"\x51" else large_push(body)
    coin.scriptSig = Script.from_bytes(arguments + push_body)
    output = PqOutput(rand, value)
    output.commitment = coin.coin.commitment
    bundle = TransparentBundle([], [], 0, [coin], [output])
    return TransactionV7(0, transparent=bundle, fee=amount - value)


def vectors():
    rows = []

    def case(name, stage, rule, tx, replacement=None):
        raw = Raw(tx)
        if replacement is not None:
            # Replace the PQ output immediately before lock_time.
            effects = raw.entry(raw.effects, TRANSPARENT)
            output = bytes(tx.transparent.pq_outputs[0])
            if not effects[2].endswith(output + bytes(4)):
                raise ValueError("expected one PQ output followed by zero lock time")
            effects[2] = effects[2][:-(len(output) + 4)] + replacement + bytes(4)
        rows.append({
            "name": name, "stage": stage, "rule": rule,
            "required_bundle_types": [TRANSPARENT] if stage == "bundle_parse" else [],
            "tx": bytes(raw), "spent_output": bytes(tx.transparent.pq_inputs[0].coin),
        })

    simple = spend()
    case("valid", "valid", "", simple)
    case("empty_sighash_info", "bundle_parse", "missing_variant", spend(info=b""))
    case("associated_data", "bundle_parse", "variant_0_data", spend(info=b"\x00\x01"))
    case("unknown_variant", "consensus", "nonzero_variant", spend(info=b"\x01"))

    output = bytes(simple.transparent.pq_outputs[0])
    for name, pair in [("unknown_format", b"\x01\x01"), ("unknown_scheme", b"\x00\x02")]:
        case(name, "consensus", "undefined_pair", simple, output[:8] + pair + output[10:])
    case("zero_value", "valid", "", spend(value=0))
    case("negative_value", "consensus", "value_range", spend(value=-1))
    maximum = spend(amount=MAX_MONEY, value=MAX_MONEY)
    case("max_value", "valid", "", maximum)
    # This also breaks ZIP 273 rule 4: the encoded delta stays 0, the combined one is -1.
    case("above_max_value", "consensus", "value_range", maximum,
         struct.pack("<q", MAX_MONEY + 1) + output[8:])

    case("body_10000", "valid", "", spend(padded_body(0)))
    case("body_10001", "script", "body_size", spend(padded_body(1)))

    reference = bytes.fromhex(REFERENCE.read_text())
    key, signature = reference[:40], reference[40:]
    if len(signature) != 7812:
        raise ValueError("expected one Bonsai public key and signature")
    body = budget_body(key)
    push = large_push(signature)
    # The last check consumes the bottom argument. Only that push changes.
    case("checks_20", "valid", "", spend(body, b"\x00" + push * 20))
    case("checks_21", "script", "check_budget", spend(body, push * 21))
    return rows


def main():
    render_tv(
        render_args(),
        "zcash_test_vectors/zip_0248_pq_invalid",
        (
            ("name", "&'static str"),
            ("stage", "&'static str"),
            ("rule", "&'static str"),
            ("required_bundle_types", "&'static [u64]"),
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("spent_output", "[u8; 42]"),
        ),
        vectors(),
    )


if __name__ == "__main__":
    main()
