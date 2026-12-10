import struct

from zcash_test_vectors.bip340_reference import schnorr_sign, schnorr_verify
from zcash_test_vectors.ironwood_zsa.issuance_auth_sig import encode_issue_auth_sig
from zcash_test_vectors.zip_0143 import SIGHASH_ALL
from .orchard.key_components import FullViewingKey, SpendingKey
from .orchard.pallas import Fp as PallasBase, Point
from .ironwood_zsa.key_components import IssuanceKeys, ZSA_BIP340_SIG_SCHEME
from .ironwood_zsa.note import derive_issued_rho
from .ironwood_zsa.digests import NUZSA_VERSION_GROUP_ID, NUZSA_TX_VERSION_BYTES, signature_digest_zsa
from .ironwood_zsa.asset_base import zsa_value_base, asset_digest, encode_asset_id, get_random_unicode_bytes, asset_desc_digest
from .utils import leos2ip
from .zc_utils import write_compact_size
from .transaction import (
    MAX_MONEY, NOTEENCRYPTION_AUTH_BYTES, ZC_SAPLING_ENCPLAINTEXT_SIZE,
    OrchardActionBase, RedPallasSignature, TransactionBase,
)
from .zip_0244 import rand_gen, populate_test_vector, generate_test_vectors, TransparentInput

# Orchard ZSA note values
ZC_IRONWOOD_ZSA_ASSET_SIZE = 32
ZC_IRONWOOD_ZSA_ENCPLAINTEXT_SIZE = ZC_SAPLING_ENCPLAINTEXT_SIZE + ZC_IRONWOOD_ZSA_ASSET_SIZE
ZC_IRONWOOD_ZSA_ENCCIPHERTEXT_SIZE = ZC_IRONWOOD_ZSA_ENCPLAINTEXT_SIZE + NOTEENCRYPTION_AUTH_BYTES

# SighashInfo V0
SIGHASH_INFO_V0 = [0] + [] # sighashInfo = [sighashVersion] || associatedData

# Must match Proof::expected_proof_size for OrchardZSA in QED-it/orchard.
IRONWOOD_ZSA_BASE_PROOF_SIZE = 2848
IRONWOOD_ZSA_PER_ACTION_PROOF_SIZE = 2272

# ZIP 226 constrains the maximum amount that can be burnt to MAX_BURN_VALUE.
MAX_BURN_VALUE = 2**63 - 1

# ZIP 227 caps the total issued supply of any Asset at MAX_ISSUE.
MAX_ISSUE = 2**64 - 1

# ZIP 227 reference notes go to the default address of the all-zero Orchard spending key.
_ref_fvk = FullViewingKey.from_spending_key(SpendingKey(bytes(32)))
REFERENCE_NOTE_RECIPIENT = _ref_fvk.default_d() + bytes(_ref_fvk.default_pkd())


def ironwood_zsa_proof_size(num_actions):
    return IRONWOOD_ZSA_BASE_PROOF_SIZE + IRONWOOD_ZSA_PER_ACTION_PROOF_SIZE * num_actions


class IronwoodZSAActionDescription(OrchardActionBase):
    def __init__(self, rand, sighash_info):
        super().__init__(ZC_IRONWOOD_ZSA_ENCCIPHERTEXT_SIZE, rand)
        self.spendAuthSigInfo = sighash_info


class AssetBurnDescription(object):
    def __init__(self, rand):
        isk = IssuanceKeys(rand.b(32))
        desc_size = rand.u32() % 512 + 1
        desc_bytes = get_random_unicode_bytes(desc_size, rand)
        asset_desc_hash = asset_desc_digest(desc_bytes)
        asset_digest_bytes = asset_digest(
            encode_asset_id(isk.ik_encoding, asset_desc_hash)
        )
        self.assetBase: Point = zsa_value_base(asset_digest_bytes)
        self.valueBurn = (rand.u64() % MAX_BURN_VALUE) + 1

    def __bytes__(self):
        return bytes(self.assetBase) + struct.pack('<Q', self.valueBurn)


class IssueActionDescription(object):
    def __init__(self, rand, nf, i_a):
        self.assetDescSize = rand.u32() % 512 + 1
        self.asset_desc_hash = asset_desc_digest(get_random_unicode_bytes(self.assetDescSize, rand))
        self.vNotes = []
        remaining = MAX_ISSUE  # The note values of an action must not sum past MAX_ISSUE.
        for i_n in range(rand.u8() % 5):
            # Note 0 is the reference note of the Asset's first issuance: value 0, fixed recipient.
            self.vNotes.append(IssueNoteDescription(rand, nf, i_a, i_n, remaining if i_n else 0))
            remaining -= self.vNotes[-1].value
        if self.vNotes:
            self.vNotes[0].recipient = REFERENCE_NOTE_RECIPIENT
        self.flagsIssuance = rand.u8() & 1  # Only one bit is reserved for the finalize flag currently
        if len(self.vNotes) == 0:
            # nNotes = 0 only finalizes an Asset that was issued earlier, so the finalize flag must be set.
            self.flagsIssuance = 1

    def __bytes__(self):
        ret = b''

        ret += bytes(self.asset_desc_hash)
        ret += write_compact_size(len(self.vNotes))
        if len(self.vNotes) > 0:
            for note in self.vNotes:
                ret += bytes(note)
        ret += struct.pack('B', self.flagsIssuance)

        return ret


class IssueNoteDescription(object):
    def __init__(self, rand, nf, i_a, i_n, max_value):
        fvk_r = FullViewingKey.from_spending_key(SpendingKey(rand.b(32)))
        self.recipient = fvk_r.default_d() + bytes(fvk_r.default_pkd())
        self.value = rand.u64() % (max_value + 1)
        self.rho = derive_issued_rho(nf, i_a, i_n)
        self.rseed = rand.b(32)

    def __bytes__(self):
        ret = b''
        ret += bytes(self.recipient)
        ret += struct.pack('<Q', self.value)
        ret += bytes(self.rho)
        ret += self.rseed

        return ret


class ActionGroupDescription(object):
    def __init__(self, rand, anchor_ironwood, is_coinbase, needs_spends, needs_outputs, enable_zsa, have_burn, sighash_info):
        self.vActionsIronwood = []
        # There must always be a non-zero number of Action Descriptions in an Action Group.
        for _ in range(rand.u8() % 4 + 1):
            self.vActionsIronwood.append(IronwoodZSAActionDescription(rand, sighash_info))
        # flagsIronwood, from LSB to MSB: enableSpends, enableOutputs, enableCrossAddress (ZIP 2006),
        # enableZSA; the remaining bits MUST be 0. At least one of enableSpends and enableOutputs
        # MUST be set; enableCrossAddress may take either value.
        self.flagsIronwood = rand.a([0b001, 0b010, 0b011, 0b101, 0b110, 0b111])
        if enable_zsa:
            # Set enableZSA by OR with 0b00001000.
            self.flagsIronwood |= 8
        if is_coinbase:
            # In coinbase transactions, enableSpends and enableZSA MUST be 0, so set enableOutputs = 1
            # and keep the drawn enableCrossAddress.
            self.flagsIronwood = (self.flagsIronwood & 0b100) | 0b010
        else:
            if needs_spends:
                self.flagsIronwood |= 0b001
            if needs_outputs:
                self.flagsIronwood |= 0b010
        self.anchorIronwood = anchor_ironwood
        self.nAGExpiryHeight = 0

        # OrchardZSA Burn Fields
        self.vAssetBurnIronwoodZSA = []
        if have_burn:
            for _ in range(rand.u8() % 5):
                self.vAssetBurnIronwoodZSA.append(AssetBurnDescription(rand))

        self.proofsIronwood = rand.b(ironwood_zsa_proof_size(len(self.vActionsIronwood)))

    def __bytes__(self):
        ret = b''
        ret += write_compact_size(len(self.vActionsIronwood))
        for desc in self.vActionsIronwood:
            ret += bytes(desc)  # Excludes spendAuthSig
        ret += struct.pack('B', self.flagsIronwood)
        ret += bytes(self.anchorIronwood)
        ret += struct.pack('<I', self.nAGExpiryHeight)
        ret += self.ironwood_zsa_burn_field_bytes()
        ret += write_compact_size(len(self.proofsIronwood))
        ret += self.proofsIronwood
        for desc in self.vActionsIronwood:
            ret += write_compact_size(len(desc.spendAuthSigInfo))
            ret += bytes(desc.spendAuthSigInfo)
            ret += bytes(desc.spendAuthSig)

        return ret

    def ironwood_zsa_burn_field_bytes(self):
        ret = b''
        ret += write_compact_size(len(self.vAssetBurnIronwoodZSA))
        if len(self.vAssetBurnIronwoodZSA) > 0:
            for desc in self.vAssetBurnIronwoodZSA:
                ret += bytes(desc)
        return ret


class TransactionZSA(TransactionBase):
    def __init__(self, rand, consensus_branch_id, sighash_info, have_ironwood_zsa=True, enable_zsa=True, have_burn=True, have_issuance=True):
        # Decide which transaction parts will be generated.
        flip_coins = rand.u8()
        have_transparent_in = (flip_coins >> 0) % 2
        have_transparent_out = (flip_coins >> 1) % 2
        is_coinbase = (not have_transparent_in) and (flip_coins >> 4) % 2

        if have_burn or have_issuance:
            is_coinbase = False # We cannot have burns or issuance in a coinbase transaction.

        if not have_ironwood_zsa:
            # Without IronwoodZSA, we must have transparent inputs (unless coinbase) and transparent outputs.
            have_transparent_in = not is_coinbase
            have_transparent_out = True

        # We cannot have burns without an IronwoodZSA bundle.
        assert have_ironwood_zsa or not have_burn

        # We cannot have issuance without an IronwoodZSA bundle.
        assert have_ironwood_zsa or not have_issuance

        # We cannot have burns when enableZSA is 0, since a Custom Asset burn cannot balance.
        assert enable_zsa or not have_burn

        # The Header and Transparent Fields are initialized in the super class.
        super().__init__(rand, have_transparent_in, have_transparent_out, is_coinbase)

        self.vSighashInfo = [sighash_info] * len(self.vin) # Transparent SighashInfo

        # Common Transaction Fields
        self.nVersionGroupId = NUZSA_VERSION_GROUP_ID
        self.nConsensusBranchId = consensus_branch_id

        # IronwoodZSA Transaction Fields
        self.vActionGroupsIronwood = []
        if have_ironwood_zsa:
            # We allow for valueBalanceIronwood to be in the range [-MAX_MONEY, MAX_MONEY].
            value_balance_ironwood = rand.u64() % (2 * MAX_MONEY + 1) - MAX_MONEY
            self.anchorIronwood = PallasBase(leos2ip(rand.b(32)))
            self.bindingSigIronwood = RedPallasSignature(rand)
            self.bindingSigIronwoodInfo = sighash_info
            # For ZSA (pre-Swaps) we have a maximum of one Action Group.
            ag = ActionGroupDescription(rand, self.anchorIronwood, self.is_coinbase(), len(self.vin) == 0, len(self.vout) == 0, enable_zsa, have_burn, sighash_info)
            self.vActionGroupsIronwood.append(ag)
            if not ag.flagsIronwood & 0b001:
                # If enableSpends is not set, then v^balanceIronwood cannot be positive.
                value_balance_ironwood = -abs(value_balance_ironwood)
            if not ag.flagsIronwood & 0b010:
                # If enableOutputs is not set, then v^balanceIronwood cannot be negative.
                value_balance_ironwood = abs(value_balance_ironwood)
            self.valueBalanceIronwood = value_balance_ironwood
        else:
            # If valueBalanceIronwood is not present in the serialized transaction, then
            # v^balanceIronwood is defined to be 0.
            self.valueBalanceIronwood = 0

        # IronwoodZSA Issuance Fields
        self.vIssueActions = []
        self.issuer = []
        if have_issuance:
            self.isk = rand.b(32)
            self.issuer = IssuanceKeys(self.isk).ik_encoding
            # ZIP 227: Issue Note rho values are derived from the first Action's nullifier.
            nf = self.vActionGroupsIronwood[0].vActionsIronwood[0].nullifier
            for i_a in range(rand.u8() % 5 + 1):
                self.vIssueActions.append(IssueActionDescription(rand, nf, i_a))

            self.t_inputs = [TransparentInput(nIn, rand) for nIn in range(len(self.vin))]
            sighash = signature_digest_zsa(self, self.t_inputs, SIGHASH_ALL, None)

            self.issueAuthSigInfo = sighash_info
            self.issueAuthSig = encode_issue_auth_sig(ZSA_BIP340_SIG_SCHEME,
                                    schnorr_sign(sighash, self.isk, b'\0' * 32)
                                )

        if len(self.vIssueActions) == 0:
            assert len(self.issuer) == 0

    @staticmethod
    def version_bytes():
        return NUZSA_TX_VERSION_BYTES

    def transparent_sighash_info_bytes(self):
        ret = b''
        for sighash_info in self.vSighashInfo:
            ret += write_compact_size(len(sighash_info))
            ret += bytes(sighash_info)
        return ret

    def issuance_field_bytes(self):
        ret = b''
        ret += write_compact_size(len(self.issuer))
        if len(self.issuer) > 0:
            ret += self.issuer
        ret += write_compact_size(len(self.vIssueActions))
        if len(self.vIssueActions) > 0:
            for desc in self.vIssueActions:
                ret += bytes(desc)
            ret += write_compact_size(len(self.issueAuthSigInfo))
            ret += bytes(self.issueAuthSigInfo)
            ret += write_compact_size(len(self.issueAuthSig))
            ret += bytes(self.issueAuthSig)
        return ret

    def __bytes__(self):
        ret = b''

        # Header and Transparent Transaction Fields
        ret += super().to_bytes(self.version_bytes(), self.nVersionGroupId, self.nConsensusBranchId)

        # IronwoodZSA Transaction Fields
        ret += write_compact_size(len(self.vActionGroupsIronwood))
        if len(self.vActionGroupsIronwood) > 0:
            for ag in self.vActionGroupsIronwood:
                ret += bytes(ag)
            ret += struct.pack('<q', self.valueBalanceIronwood)
            ret += write_compact_size(len(self.bindingSigIronwoodInfo))
            ret += bytes(self.bindingSigIronwoodInfo)
            ret += bytes(self.bindingSigIronwood)

        # IronwoodZSA Issuance Fields
        ret += self.issuance_field_bytes()

        return ret


def main():
    consensus_branch_id = 0xffff_5a53  # NUZSA
    rand = rand_gen()
    test_vectors = []

    # Since the burn fields are within the Ironwood ZSA fields, we can't have burn without Ironwood ZSA.
    # We also cannot have issuance without Ironwood ZSA.
    # We also cannot have burn when enable_zsa is False.
    # This gives us the following choices for [have_ironwood_zsa, enable_zsa, have_burn, have_issuance]:
    allowed_choices = [
        [False, False, False, False],
        [True, False, False, False],
        [True, False, False, True],
        [True, True, False, True],
        [True, True, False, False],
        [True, True, True, False],
        [True, True, True, True]
    ]

    txs = []
    for choice in allowed_choices:
        for _ in range(2):    # We generate two test vectors for each choice.
            tx = TransactionZSA(rand, consensus_branch_id, SIGHASH_INFO_V0, *choice)
            txs.append(tx)
            populate_test_vector(rand, test_vectors, tx, True)
            # issueAuthSig must verify against the published sighash_shielded (strip the scheme bytes).
            if tx.vIssueActions:
                assert schnorr_verify(test_vectors[-1]['sighash_shielded'], tx.issuer[1:], tx.issueAuthSig[1:])

    assert any(tx.valueBalanceIronwood > 0 for tx in txs)
    assert any(tx.valueBalanceIronwood < 0 for tx in txs)

    generate_test_vectors('zcash_test_vectors/transaction_zsa', test_vectors)


if __name__ == '__main__':
    main()
