"""Z48B and Z48P encodings that must be refused, for ZIP 48 Revision 1.

Each vector is made from a valid encoding of `zip_0048_interchange`, usually by one
change, or is a valid encoding given to the wrong reader. `rule` is the rule it
breaks (ZIP 48 at zcash/zips bf9cffbe27eabd35c03b4531d01780c9ec398d71). `network` is
the network of the implementation that reads the encoding. `stage` says which kind
of rule it is:

- `decode`: a rule on the encoding. A decoder must refuse it.
- `wallet`: ZIP 48 gives the rule to the wallet that accepts the batch, not to the
  decoder. A decoder may accept or refuse it; a wallet must refuse it. A wallet has
  more checks than these two, such as the authentication of each contribution.
"""

from .output import render_args, render_tv
from .zip_0048_interchange import BYTES, STR, encode_batch, encode_policy, key_origin


def invalid_corpus():
    # The examples printed in the ZIP. Building only these avoids every key derivation.
    signer, keys = (b"\x09" * 32, 3, 0), [b"\x0a" * 40, b"\x0b" * 40]
    zb = encode_batch("testnet", 9, signer, keys)
    za = encode_batch("testnet", 9, None, keys)
    zb_mainnet = encode_batch("mainnet", 9, signer, keys)
    signers = [(b"\x07" * 32, 3, 0), (b"\x06" * 32, 3, 1)]
    keys = [[b"\x03" * 40, b"\x02" * 40], [b"\x01" * 40]]
    zp = encode_policy("testnet", 1, 0, list(zip(signers, keys)))
    zn = encode_policy("testnet", 1, 0, [(None, x) for x in keys])
    zp_mainnet = encode_policy("mainnet", 1, 0, list(zip(signers, keys)))
    z9 = encode_policy("testnet", 1, 9, [((b"\x08" * 32, 3, 0), [b"\x04" * 40]), (None, [b"\x05" * 40])])
    vectors = []

    def add(kind, name, encoding, rule, network="testnet", stage="decode"):
        vectors.append({
            "kind": kind, "name": name, "network": network, "stage": stage, "rule": rule,
            "encoding": encoding,
        })

    def put(source, offset, new):
        """Replace the byte at `offset` with the bytes `new`."""
        return source[:offset] + new + source[offset + 1:]

    # Z48B layout of `zb`: 0..8 header, 8 network, 9 format, 10 scheme, 11 start, 12 option tag,
    # 13..45 fingerprint, 45 ZIP number, 46 path length, 47 coin type, 48 account, 49..52 script type,
    # 52 change, 53 child, 54 scheme, 55 mode, 56 key count, 57.. keys.
    B = "Z48B"
    add(B, "wrong magic", b"Z48P" + zb[4:], "incorrect header")
    add(B, "header version 2", put(zb, 4, b"\x02"), "incorrect header")
    add(B, "header version 2^24 + 1", put(zb, 7, b"\x01"), "incorrect header")
    add(B, "Testnet batch, Mainnet wallet", zb, "network different from its own", "mainnet", "wallet")
    add(B, "Mainnet batch, Testnet wallet", zb_mainnet, "network different from its own", stage="wallet")
    add(B, "unknown network byte 2", put(zb, 8, b"\x02"), "network byte is 0 or 1")
    add(B, "format 1", put(zb, 9, b"\x01"), "unsupported format")
    add(B, "scheme 2", put(zb, 10, b"\x02"), "unsupported scheme")
    add(B, "scheme 2, origin omitted", put(za, 10, b"\x02"), "unsupported scheme")
    add(B, "start differs from the origin's child (example in the ZIP)", put(zb, 11, b"\x08"),
        "origin last path element differs from start")
    add(B, "non-minimal start (89 00)", put(zb, 11, b"\x89\x00"), "non-minimal varint")
    add(B, "start 2^31", put(za, 11, b"\x80\x80\x80\x80\x08"), "start at or above 2^31")
    add(B, "start 2^32 - 1", put(za, 11, b"\xff\xff\xff\xff\x0f"), "start at or above 2^31")
    add(B, "start varint overflows 32 bits", put(za, 11, b"\xff\xff\xff\xff\x10"), "invalid varint")
    add(B, "start 2^31 - 1 with two keys", put(za, 11, b"\xff\xff\xff\xff\x07"), "count above 2^31 - start")
    add(B, "option tag 2", put(zb, 12, b"\x02"), "invalid option tag")
    add(B, "ZIP number 49", put(zb, 45, b"\x31"), "origin ZIP number is 48")
    add(B, "non-minimal ZIP number (b0 00)", put(zb, 45, b"\xb0\x00"), "non-minimal varint")
    add(B, "non-minimal path length (85 00)", put(zb, 46, b"\x85\x00"), "non-minimal varint")
    add(B, "path of four elements, start 0", put(zb, 11, b"\x00")[:46] + b"\x04" + zb[47:53] + zb[54:],
        "path has exactly five elements")
    add(B, "path of six elements", zb[:46] + b"\x06" + zb[47:53] + b"\x00" + zb[53:], "path has exactly five elements")
    add(B, "Mainnet coin type in a Testnet batch", put(zb, 47, b"\x85\x01"), "coin type is 1 for Testnet")
    add(B, "Testnet coin type in a Mainnet batch", put(zb, 8, b"\x00"), "coin type is 133 for Mainnet",
        "mainnet")
    add(B, "non-minimal coin type (81 00)", put(zb, 47, b"\x81\x00"), "non-minimal varint")
    add(B, "coin type 2^32 + 1", put(zb, 47, b"\x81\x80\x80\x80\x10"), "invalid varint")
    add(B, "hardened account in the path", put(zb, 48, b"\x83\x80\x80\x80\x08"), "elements carry no hardening bit")
    add(B, "script type 133272", put(zb, 49, b"\x98"), "third path element is 133273")
    add(B, "change 1", put(zb, 52, b"\x01"), "fourth path element is 0")
    add(B, "origin child 8, start 9", put(zb, 53, b"\x08"), "origin last path element differs from start")
    add(B, "origin scheme 0", put(zb, 54, b"\x00"), "origin scheme differs from the enclosing scheme")
    add(B, "mode 2", put(zb, 55, b"\x02"), "mode is 0 or 1")
    add(B, "no keys", zb[:56] + b"\x00", "count at least 1")
    add(B, "count 3 with two keys", put(zb, 56, b"\x03"), "fewer than 40 * count bytes remain")
    add(B, "count 2^31 - 9 with two keys", put(zb, 56, b"\xf7\xff\xff\xff\x07"), "fewer than 40 * count bytes remain")
    add(B, "count 2^29 + 2 with two keys: 40 * count is 80 modulo 2^32",
        put(zb, 56, b"\x82\x80\x80\x80\x02"), "fewer than 40 * count bytes remain")
    add(B, "non-minimal count (82 00)", put(zb, 56, b"\x82\x00"), "non-minimal varint")
    add(B, "count 2^32 + 2 with two keys", put(zb, 56, b"\x82\x80\x80\x80\x10"), "count above 2^31 - start")
    add(B, "last byte missing", zb[:-1], "fewer than 40 * count bytes remain")
    add(B, "cut inside the fingerprint", zb[:30], "truncated field")
    add(B, "one byte after the batch", zb + b"\x00", "trailing bytes")
    add(B, "the same key twice", zb[:97] + zb[57:97], "public key repeated in the batch", stage="wallet")

    # Z48P layout of `zp`: 0..8 header, 8 network, 9 format, 10 scheme, 11 threshold, 12 start, 13 n,
    # 14 tag, 15..58 origin 1, 58 count, 59..139 keys, 139 tag, 140..183 origin 2, 183 count, 184..224 key.
    # Origin 2: 172 ZIP number, 173 path length, 174 coin type, 175 account, 176..179 script type,
    # 179 change, 180 child, 181 scheme, 182 mode.
    P = "Z48P"
    add(P, "wrong magic", b"Z48B" + zp[4:], "incorrect header")
    add(P, "header version 2", put(zp, 4, b"\x02"), "incorrect header")
    add(P, "header version 2^24 + 1", put(zp, 7, b"\x01"), "incorrect header")
    add(P, "unknown network byte 2", put(zp, 8, b"\x02"), "network byte is 0 or 1")
    add(P, "Testnet policy, Mainnet decoder", zp, "network different from its own", "mainnet")
    add(P, "Mainnet policy, Testnet decoder", zp_mainnet, "network different from its own")
    add(P, "format 1", put(zp, 9, b"\x01"), "unsupported format")
    add(P, "scheme 2", put(zp, 10, b"\x02"), "unsupported scheme")
    add(P, "scheme 2, no origins", put(zn, 10, b"\x02"), "unsupported scheme")
    add(P, "threshold 0", put(zp, 11, b"\x00"), "1 <= k <= n")
    add(P, "threshold 3 of 2", put(zp, 11, b"\x03"), "1 <= k <= n")
    add(P, "one cosigner", put(zp, 13, b"\x01")[:139], "2 <= n <= 20")
    add(P, "n = 1 with two lists present", put(zp, 13, b"\x01"), "2 <= n <= 20")
    add(P, "n = 21 with 21 lists present",
        zn[:13] + b"\x15" + b"".join(b"\x00\x01" + bytes([j]) * 40 for j in range(21)), "2 <= n <= 20")
    add(P, "n = 0", put(zp, 13, b"\x00"), "2 <= n <= 20")
    add(P, "n = 3 with two lists present", put(zp, 13, b"\x03"), "truncated field")
    add(P, "non-minimal start (80 00)", put(zp, 12, b"\x80\x00"), "non-minimal varint")
    add(P, "start varint overflows 32 bits", put(zn, 12, b"\xff\xff\xff\xff\x10"), "invalid varint")
    add(P, "start 2^31", put(zn, 12, b"\x80\x80\x80\x80\x08"), "start at or above 2^31")
    add(P, "non-minimal n (82 00)", put(zp, 13, b"\x82\x00"), "non-minimal varint")
    add(P, "non-minimal key count (82 00)", put(zp, 58, b"\x82\x00"), "non-minimal varint")
    add(P, "n = 2^32 + 2 with two lists present", put(zp, 13, b"\x82\x80\x80\x80\x10"), "2 <= n <= 20")
    add(P, "key count 2^32 + 2 with two keys", put(zp, 58, b"\x82\x80\x80\x80\x10"),
        "count above 2^31 - start")
    add(P, "start 1 with origins at child 0", put(zp, 12, b"\x01"), "origin last path element differs from start")
    add(P, "start 8 with an origin at child 9 (example in the ZIP)", put(z9, 12, b"\x08"),
        "origin last path element differs from start")
    add(P, "second origin at child 1, start 0", put(zp, 180, b"\x01"), "origin last path element differs from start")
    add(P, "Mainnet coin type in the second origin", put(zp, 174, b"\x85\x01"), "coin type is 1 for Testnet")
    add(P, "Testnet coin type in a Mainnet policy", put(zp, 8, b"\x00"), "coin type is 133 for Mainnet",
        "mainnet")
    add(P, "non-minimal coin type in the second origin (81 00)", put(zp, 174, b"\x81\x00"),
        "non-minimal varint")
    add(P, "ZIP number 49 in the second origin", put(zp, 172, b"\x31"), "origin ZIP number is 48")
    add(P, "non-minimal ZIP number in the second origin (b0 00)", put(zp, 172, b"\xb0\x00"),
        "non-minimal varint")
    add(P, "non-minimal path length in the second origin (85 00)", put(zp, 173, b"\x85\x00"),
        "non-minimal varint")
    add(P, "path of four elements in the second origin", zp[:173] + b"\x04" + zp[174:180] + zp[181:],
        "path has exactly five elements")
    add(P, "path of six elements in the second origin", zp[:173] + b"\x06" + zp[174:180] + b"\x00" + zp[180:],
        "path has exactly five elements")
    add(P, "hardened account in the second origin", put(zp, 175, b"\x83\x80\x80\x80\x08"),
        "elements carry no hardening bit")
    add(P, "script type 133272 in the second origin", put(zp, 176, b"\x98"), "third path element is 133273")
    add(P, "change 1 in the second origin", put(zp, 179, b"\x01"), "fourth path element is 0")
    add(P, "scheme 0 in the second origin", put(zp, 181, b"\x00"), "origin scheme differs from the enclosing scheme")
    add(P, "mode 2 in the second origin", put(zp, 182, b"\x02"), "mode is 0 or 1")
    add(P, "start 2^31 - 1 with two keys", put(zn, 12, b"\xff\xff\xff\xff\x07"), "count above 2^31 - start")
    # `zn` has its lists at 14..96 (two keys) and 96..138 (one key). Here the longer one comes second.
    add(P, "start 2^31 - 1 with one key in the first list and two in the second",
        put(zn, 12, b"\xff\xff\xff\xff\x07")[:18] + zn[96:] + zn[14:96], "count above 2^31 - start")
    add(P, "no keys in the second list", zp[:183] + b"\x00", "count at least 1")
    add(P, "count 2 with one key in the second list", put(zp, 183, b"\x02"), "fewer than 40 * count bytes remain")
    add(P, "count 2^29 + 1 with one key in the second list: 40 * count is 40 modulo 2^32",
        put(zp, 183, b"\x81\x80\x80\x80\x02"), "fewer than 40 * count bytes remain")
    add(P, "second origin equal to the first", zp[:139] + zp[14:58] + zp[183:], "duplicate disclosed origins")
    add(P, "a key of the first list repeated in the second", zp[:184] + zp[99:139],
        "public key repeated anywhere in the policy")
    add(P, "the same key at the same child in both lists", zp[:184] + zp[59:99],
        "public key repeated anywhere in the policy")
    add(P, "a key repeated inside one list", zp[:99] + zp[59:99] + zp[139:], "public key repeated anywhere in the policy")
    add(P, "a key of the first list repeated in the second, no origins", zn[:98] + zn[16:56],
        "public key repeated anywhere in the policy")
    # Three cosigners, one key each. A reader that compares only neighbours, or only
    # with the first cosigner, accepts one of these.
    lists = [b"\x01" + key_origin("testnet", (bytes([j]) * 32, 3, 0), 0) + b"\x01" for j in (7, 6, 5)]
    three = zp[:13] + b"\x03" + lists[0] + b"\x01" * 40 + lists[1] + b"\x02" * 40
    add(P, "third origin equal to the first", three + lists[0] + b"\x03" * 40, "duplicate disclosed origins")
    add(P, "third origin equal to the second", three + lists[1] + b"\x03" * 40, "duplicate disclosed origins")
    add(P, "the key of the first list repeated in the third", three + lists[2] + b"\x01" * 40,
        "public key repeated anywhere in the policy")
    add(P, "the key of the second list repeated in the third", three + lists[2] + b"\x02" * 40,
        "public key repeated anywhere in the policy")
    add(P, "a key repeated inside the second list", zp[:183] + b"\x02" + zp[184:] * 2,
        "public key repeated anywhere in the policy")
    add(P, "option tag 2 on the second list", put(zp, 139, b"\x02"), "invalid option tag")
    add(P, "last byte missing", zp[:-1], "fewer than 40 * count bytes remain")
    add(P, "one byte after the policy", zp + b"\x00", "trailing bytes")
    add(P, "a Z48B batch", zb, "incorrect header")
    return vectors


def main():
    render_tv(render_args(), "zcash_test_vectors/zip_0048_invalid", (
        ("kind", STR), ("name", STR), ("network", STR), ("stage", STR), ("rule", STR),
        ("encoding", BYTES),
    ), invalid_corpus())
