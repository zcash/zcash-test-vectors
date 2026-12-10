#!/usr/bin/env python3
import sys;

assert sys.version_info[0] >= 3, "Python 3 required."

from ..orchard.pallas import Fp, Point
from ..orchard.key_components import derive_nullifier
from ..output import render_args, render_tv

from zcash_test_vectors.bip340_reference import pubkey_gen
from zcash_test_vectors.ironwood_zsa.asset_base import native_asset


#
# Key components
#

# The algorithm byte prefix for the encoding of the BIP340 Schnorr signature in ZIP227 is 0x00.
ZSA_BIP340_SIG_SCHEME = b'\0'

# This function provides the encoding of the issuance key, with the algorithm byte prefix.
def encode_ik(algorithm_byte, ik):
    return algorithm_byte + ik

# The IssuanceKeys class contains the two issuance keys, isk and ik.
# The instantiation is done using the byte representation of isk, and it generates ik appropriately.
class IssuanceKeys(object):
    def __init__(self, data):
        self.isk = data

        if len(self.isk) != 32 or self.isk == b'\0' * 32:
            raise ValueError("invalid issuer key")

        self.ik = pubkey_gen(self.isk)

        self.ik_encoding = encode_ik(ZSA_BIP340_SIG_SCHEME, self.ik)


def main():
    args = render_args()

    from .note import OrchardZSANote
    from ..orchard.key_components import KeyInit
    from random import Random
    from ..rand import Rand

    rng = Random(0xabad533d)

    def randbytes(l):
        ret = []
        while len(ret) < l:
            ret.append(rng.randrange(0, 256))
        return bytes(ret)

    rand = Rand(randbytes)

    test_vectors = []
    for i in range(0, 10):
        k = KeyInit(rand)
        isk = IssuanceKeys(rand.b(32))
        is_native = i < 5
        asset_base = native_asset() if is_native else Point.rand(rand)
        note = OrchardZSANote(
            k.default_d,
            k.default_pk_d,
            k.note_v,
            asset_base,
            k.note_rho,
            k.note_rseed,
        )
        # note_cm uses the original Orchard rcm, so note_cmx (its x-coordinate) matches a real note only for the native asset.
        note_cm = note.note_commitment()
        note_rcm_zsa = note.qr_rcm()
        note_cm_zsa = note.qr_note_commitment()
        note_nf = derive_nullifier(k.fvk.nk, k.note_rho, note.psi, note_cm_zsa)

        test_vectors.append({
            'sk': k.sk.data,
            'ask': bytes(k.sk.ask),
            'ak': bytes(k.fvk.ak),
            'isk': bytes(isk.isk),
            'ik_encoding': bytes(isk.ik_encoding),
            'nk': bytes(k.fvk.nk),
            'rivk': bytes(k.fvk.rivk),
            'ivk': bytes(k.fvk.ivk()),
            'ovk': k.fvk.ovk,
            'dk': k.fvk.dk,
            'default_d': k.default_d,
            'default_pk_d': bytes(k.default_pk_d),
            'internal_rivk': bytes(k.internal.rivk),
            'internal_ivk': bytes(k.internal.ivk()),
            'internal_ovk': k.internal.ovk,
            'internal_dk': k.internal.dk,
            'asset': bytes(asset_base),
            'note_v': k.note_v,
            'note_rho': bytes(k.note_rho),
            'note_rseed': bytes(k.note_rseed),
            'note_cmx': bytes(note_cm.extract()),
            'note_rcm_zsa': bytes(note_rcm_zsa),
            'note_cmx_zsa': bytes(note_cm_zsa.extract()),
            'note_nf': bytes(note_nf),
        })

    render_tv(
        args,
        'zcash_test_vectors/ironwood_zsa/key_components',
        (
            ('sk', '[u8; 32]'),
            ('ask', '[u8; 32]'),
            ('ak', '[u8; 32]'),
            ('isk', '[u8; 32]'),
            ('ik_encoding', '[u8; 33]'),
            ('nk', '[u8; 32]'),
            ('rivk', '[u8; 32]'),
            ('ivk', '[u8; 32]'),
            ('ovk', '[u8; 32]'),
            ('dk', '[u8; 32]'),
            ('default_d', '[u8; 11]'),
            ('default_pk_d', '[u8; 32]'),
            ('internal_rivk', '[u8; 32]'),
            ('internal_ivk', '[u8; 32]'),
            ('internal_ovk', '[u8; 32]'),
            ('internal_dk', '[u8; 32]'),
            ('asset', '[u8; 32]'),
            ('note_v', 'u64'),
            ('note_rho', '[u8; 32]'),
            ('note_rseed', '[u8; 32]'),
            ('note_cmx', '[u8; 32]'),
            ('note_rcm_zsa', '[u8; 32]'),
            ('note_cmx_zsa', '[u8; 32]'),
            ('note_nf', '[u8; 32]'),
        ),
        test_vectors,
    )


if __name__ == '__main__':
    main()
