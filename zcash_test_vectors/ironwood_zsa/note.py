import struct

from .commitments import note_commit
from ..orchard.key_components import diversify_hash, prf_expand
from ..orchard.note import OrchardNote, OrchardNotePlaintext
from ..orchard.utils import to_base, to_scalar
from ..utils import i2leosp, leos2bsp


# ZIP 227 DeriveIssuedRho(nf_{0,0}, index_Action, index_Note).
def derive_issued_rho(nf, i_a, i_n):
    return to_base(prf_expand(bytes(nf), b'\x84' + i2leosp(32, i_a) + i2leosp(32, i_n)))


class OrchardZSANote(OrchardNote):
    def __init__(self, d, pk_d, v, asset, rho, rseed):
        super().__init__(d, pk_d, v, rho, rseed)
        self.asset = bytes(asset)  # Accept a Point or its 32-byte encoding; store the bytes.

    def __eq__(self, other):
        if other is None:
            return False
        return (
                super().__eq__(other) and
                self.asset == other.asset
        )

    def qr_rcm(self):
        g_d = diversify_hash(self.d)
        return to_scalar(prf_expand(
            self.rseed,
            b'\x0e' +
            bytes(g_d) +
            bytes(self.pk_d) +
            i2leosp(64, self.v) +
            bytes(self.rho) +
            bytes(self.psi) +
            bytes(self.asset),
            ))

    def note_commitment(self):
        g_d = diversify_hash(self.d)
        return note_commit(self.rcm, leos2bsp(bytes(g_d)), leos2bsp(bytes(self.pk_d)), self.v, leos2bsp(bytes(self.asset)), self.rho, self.psi)

    def qr_note_commitment(self):
        g_d = diversify_hash(self.d)
        return note_commit(self.qr_rcm(), leos2bsp(bytes(g_d)), leos2bsp(bytes(self.pk_d)), self.v, leos2bsp(bytes(self.asset)), self.rho, self.psi)

    def note_plaintext(self, memo):
        return OrchardZSANotePlaintext(self.d, self.v, self.rseed, self.asset, memo)

# https://zips.z.cash/zip-0226#note-structure-commitment
class OrchardZSANotePlaintext(OrchardNotePlaintext):
    def __init__(self, d, v, rseed, asset, memo):
        super().__init__(d, v, rseed, memo)
        self.leadbyte = bytes.fromhex('f0')
        self.asset = bytes(asset)  # Accept a Point or its 32-byte encoding; store the bytes.

    @staticmethod
    def from_bytes(buf):
        if buf[0] != 0xf0:  # vZSA allows only lead byte 0xF0.
            raise ValueError("invalid lead byte")
        return OrchardZSANotePlaintext(
            buf[1:12],   # d
            struct.unpack('<Q', buf[12:20])[0],  # v
            buf[20:52],  # rseed
            buf[52:84],  # asset
            buf[84:596]  # memo
        )

    def __bytes__(self):
        return (
            super().__bytes__()[:-512] +
            self.asset +
            self.memo
        )
