//! Fixed vectors for post-quantum inputs and outputs in the v7 transparent bundle (ZIP 248
//! bundle type 0, variant 0).
//!
//! Five v7 transactions. The legacy-only one has a transparent bundle with one legacy input
//! and two legacy outputs, so its PQ lists are two zero counts. The mixed one adds two PQ
//! inputs and two PQ outputs to the same bundle. The PQ-only one has those PQ inputs and
//! outputs and no legacy entry, and the PQ-outputs one a legacy input funding two PQ
//! outputs. Each of these has an input, so it ends its transparent effecting data with the
//! lock time, after the PQ lists. The coinbase one pays one PQ output and has no input, so
//! it has no lock time and no transparent authorizing data. The expected values were
//! produced by this implementation and pinned here, so that any change to the encoding,
//! its digests or the outpoint numbering fails a test. The mixed and PQ-only vectors also
//! pin the digest each PQ input signs, and the legacy-only, mixed and PQ-outputs vectors
//! the digest their legacy input signs. Every one of those digests commits to the PQ coins
//! the PQ inputs spend (S.4b), which is the digest of no coins in a vector without PQ
//! inputs.
//! `scripts/tests/test_zip248_pq_vectors.py` checks every pinned identifier, commitment,
//! and PQ and legacy signature digest against the independent Python oracle,
//! `scripts/zip248/oracle.py`, and encodes the mixed vector from its parts. The input
//! scripts are fixed bytes, not valid spends, and nothing here verifies a signature.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use ::transparent::{
    address::Script,
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    pq::ParameterSet,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script::Code;

use crate::transaction::{
    Transaction, TransactionData,
    pq::{PqInputError, pq_sighash, transparent_sighash},
    v7::{
        BundleType, CoinbaseBundle, Envelope, LockboxDeposit, LockboxId, PqParts, PqTxIn, PqTxOut,
        V7Fields, bundle_digests,
        pq::{parts_auth_digest, parts_effects_digest},
        pq_outpoint, pq_output_index,
    },
};

/// The lock time of every vector with an input. Each encodes it after its PQ lists, the
/// PQ-only vector included.
const LOCK_TIME: u32 = 2_999_990;

/// The legacy-only transaction, as written on the wire.
const LEGACY_TX: &str = concat!(
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000",
    "4401010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff022c010000000000000152c80000000000000001530000b6c62d000100000401000151",
);
/// The legacy-only transaction's identifier, in its internal byte order.
const LEGACY_TXID: &str = "ae82679326a1ce37612a76e988b844714605c02204bc70bdbdd645725bfb71f9";
/// The legacy-only transaction's authorizing data commitment.
const LEGACY_AUTH_COMMITMENT: &str =
    "33c94ced49250111183486755a69939f5f54189411efe54780252bccae38d8ef";
/// The digest that the signature of the legacy-only transaction's legacy input signs. It
/// has no PQ inputs, so its S.4b is the digest of no coins.
const LEGACY_SIGHASHES: [&str; 1] =
    ["590ddbd60ed9f110ce692360ac8aa3f85909329bcc2b2b0aa2d558cae3eb02e7"];

/// The mixed transaction, as written on the wire.
const MIXED_TX: &str = concat!(
    "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000",
    "e801010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff022c010000000000000152c80000000000000001530202020202020202020202020202020202",
    "0202020202020202020202020202020205000000feffffff03030303030303030303030303030303",
    "03030303030303030303030303030303010000000000000002900100000000000000011111111111",
    "11111111111111111111111111111111111111111111111111111158020000000000000001222222",
    "2222222222222222222222222222222222222222222222222222222222b6c62d0001000011010001",
    "5101000502aabb01510100020151",
);
/// The mixed transaction's identifier, in its internal byte order.
const MIXED_TXID: &str = "bf2c40320aa50fbe578818378378c6a59cdc23f5051b77bb119f3d5b08b7227c";
/// The mixed transaction's authorizing data commitment.
const MIXED_AUTH_COMMITMENT: &str =
    "e16e06a5559c5f800ee83904db357cdeddcca2d5eba2bc173a551cd750438f07";
/// The mixed transaction's `transparent_effects_digest`.
const TRANSPARENT_EFFECTS_DIGEST: &str =
    "77763e6e1539dfe6b7fc2aec77fdae5207a84d9cbb5d98e445a822898177dcd2";
/// The mixed transaction's `transparent_auth_digest`.
const TRANSPARENT_AUTH_DIGEST: &str =
    "8210924fcf12cf45eba47ea510900c4fa54f999785a212f664e0d57a66e25677";
/// The digest of the mixed transaction's PQ lists.
const PQ_EFFECTS_DIGEST: &str = "16caddad59e8b78ace65951d6ba289524c5fe924ea7617f96d7a18f888be5aaf";
/// The digest of the mixed transaction's PQ inputs' authorization.
const PQ_AUTH_DIGEST: &str = "94fb1f8d02c45fcff643ceeb213254a9feb0d2983465849c5002e9c41bacc1ae";
/// The digest that the signature of the mixed transaction's legacy input signs. Its
/// S.4b commits it to the PQ coins.
const MIXED_LEGACY_SIGHASHES: [&str; 1] =
    ["57e31b0309a92cb75b6e0291d2d0d1254ba54a8b0f900fe93ef6d8df0e439442"];
/// The digest that the signatures of each of the mixed transaction's PQ inputs sign, in
/// input order.
const PQ_SIGHASHES: [&str; 2] = [
    "dfdd516ebb5ba20974386d83d6b84e5603fa23bfe210b35f7be8f6c60f8199f5",
    "ab64982c494267017f4cc453fae6f16875156e2ad0c5e9c5bc952f9dce8f5bb1",
];

/// The PQ-only transaction, as written on the wire: the mixed transaction's PQ inputs and
/// outputs, with no legacy inputs or outputs, so its legacy digests are taken over empty
/// lists.
const PQ_ONLY_TX: &str = concat!(
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000",
    "ac000002020202020202020202020202020202020202020202020202020202020202020205000000",
    "feffffff030303030303030303030303030303030303030303030303030303030303030301000000",
    "00000000029001000000000000000111111111111111111111111111111111111111111111111111",
    "11111111111111580200000000000000012222222222222222222222222222222222222222222222",
    "222222222222222222b6c62d000100000d01000502aabb01510100020151",
);
/// The PQ-only transaction's identifier, in its internal byte order.
const PQ_ONLY_TXID: &str = "d765acc70476c25586e2abb1a03674ad656112465515558bb320f6df3996093d";
/// The PQ-only transaction's authorizing data commitment.
const PQ_ONLY_AUTH_COMMITMENT: &str =
    "9939e5e4801f5781d2fbb4151bf867ef97f8a87f31420e5412dc5d00976b43d2";
/// The digest that the signatures of each of the PQ-only transaction's PQ inputs sign,
/// in input order.
const PQ_ONLY_SIGHASHES: [&str; 2] = [
    "d56f9ddbaf065520e13ed8acb6b23086349264d04d10ce2622025ed7836f111e",
    "b5ada3298a5566c6a7fca91927c3845ec9dc85b33507c8adbe80644b22224e83",
];

/// The PQ-outputs transaction, as written on the wire: one legacy input funding two PQ
/// outputs, with no legacy outputs and no PQ inputs.
const PQ_OUTPUTS_TX: &str = concat!(
    "0700008020a387879230e14264000000020000640000000000000005009cffffffffffffff010000",
    "8401010101010101010101010101010101010101010101010101010101010101010100000000ffff",
    "ffff0000029001000000000000000155555555555555555555555555555555555555555555555555",
    "55555555555555f40100000000000000016666666666666666666666666666666666666666666666",
    "666666666666666666b6c62d000100000401000151",
);
/// The PQ-outputs transaction's identifier, in its internal byte order.
const PQ_OUTPUTS_TXID: &str = "4feb6f42b6ce2018e3eea83103bdd1116a5e09f443074cee1f8d21292fc1449e";
/// The PQ-outputs transaction's authorizing data commitment. It has no PQ inputs and
/// the legacy-only transaction's one legacy input, so it is that transaction's
/// commitment.
const PQ_OUTPUTS_AUTH_COMMITMENT: &str = LEGACY_AUTH_COMMITMENT;
/// The digest that the signature of the PQ-outputs transaction's legacy input signs. It
/// has PQ outputs and no PQ inputs, so its S.4b is the digest of no coins.
const PQ_OUTPUTS_SIGHASHES: [&str; 1] =
    ["31d4b2d7ccefad418a698fffc2d690b254f77300a7fbe98c9d129decbca63e9c"];

/// The coinbase transaction, as written on the wire: it pays the block subsidy less the
/// lockbox deposit to one PQ output. With no input it has no lock time and no
/// transparent authorizing data.
const COINBASE_TX: &str = concat!(
    "0700008020a387879230e142c1c62d00020000a0eacdf7ffffffff01006015320800000000020000",
    "2e000000016015320800000000000177777777777777777777777777777777777777777777777777",
    "77777777777777010018c1c62d00902f5009000000000100301a1e0100000000000000",
);
/// The coinbase transaction's identifier, in its internal byte order.
const COINBASE_TXID: &str = "c59326e8091f823136ca0e2032f0813a5cd8a492da134835c1e646b175476602";
/// The coinbase transaction's authorizing data commitment.
const COINBASE_AUTH_COMMITMENT: &str =
    "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291";

fn read(hex_tx: &str) -> corez::io::Result<Transaction> {
    Transaction::read(&hex::decode(hex_tx).unwrap()[..], BranchId::Nu8)
}

fn envelope(hex_tx: &str) -> Envelope {
    Envelope::read(&hex::decode(hex_tx).unwrap()[..]).unwrap()
}

fn check(name: &str, actual: &[u8], expected: &str) {
    assert_eq!(hex::encode(actual), expected, "{name}");
}

fn zat(value: u64) -> Zatoshis {
    Zatoshis::const_from_u64(value)
}

/// The output the legacy input spends.
fn transparent_spent() -> Vec<TxOut> {
    vec![TxOut::new(zat(1_000), Script(Code(vec![0x51])))]
}

/// The PQ outputs the PQ inputs spend, in input order.
fn pq_spent() -> Vec<PqTxOut> {
    vec![
        PqTxOut::new(zat(700), ParameterSet::Bonsai, [0x33; 32]),
        PqTxOut::new(zat(800), ParameterSet::Bonsai, [0x44; 32]),
    ]
}

fn legacy_bundle() -> Bundle<Authorized> {
    Bundle {
        vin: vec![TxIn::from_parts(
            OutPoint::new([1; 32], 0),
            Script(Code(vec![0x51])),
            0xffff_ffff,
        )],
        vout: vec![
            TxOut::new(zat(300), Script(Code(vec![0x52]))),
            TxOut::new(zat(200), Script(Code(vec![0x53]))),
        ],
        authorization: Authorized,
    }
}

/// The PQ inputs and outputs of the mixed and PQ-only vectors.
fn pq_parts() -> PqParts<Authorized> {
    PqParts::from_parts(
        vec![
            PqTxIn::from_parts(
                OutPoint::new([2; 32], 5),
                Script(Code(vec![0x02, 0xaa, 0xbb, 0x01, 0x51])),
                0xffff_fffe,
            ),
            PqTxIn::from_parts(OutPoint::new([3; 32], 1), Script(Code(vec![0x01, 0x51])), 0),
        ],
        vec![
            PqTxOut::new(zat(400), ParameterSet::Bonsai, [0x11; 32]),
            PqTxOut::new(zat(600), ParameterSet::Bonsai, [0x22; 32]),
        ],
    )
}

/// The PQ parts of the PQ-outputs vector: two PQ outputs and no PQ inputs.
fn pq_outputs_parts() -> PqParts<Authorized> {
    PqParts::from_parts(
        vec![],
        vec![
            PqTxOut::new(zat(400), ParameterSet::Bonsai, [0x55; 32]),
            PqTxOut::new(zat(500), ParameterSet::Bonsai, [0x66; 32]),
        ],
    )
}

/// The legacy bundle of the PQ-outputs vector: the mixed vector's legacy input, which
/// funds the PQ outputs, and no legacy outputs.
fn legacy_input_only() -> Bundle<Authorized> {
    Bundle {
        vout: vec![],
        ..legacy_bundle()
    }
}

/// A v7 transaction with the mixed vector's legacy bundle and, if given, the PQ parts.
fn transaction(pq: Option<PqParts<Authorized>>) -> Transaction {
    transaction_of(Some(legacy_bundle()), pq)
}

/// A v7 transaction with the given legacy bundle and PQ parts. Each legacy input spends
/// a 1,000-zatoshi coin and each PQ input the coin [`pq_spent`] lists at its position,
/// so its one transparent delta is every coin spent less every output created, and its
/// fee balances it.
fn transaction_of(
    legacy: Option<Bundle<Authorized>>,
    pq: Option<PqParts<Authorized>>,
) -> Transaction {
    let value = |v: Zatoshis| i64::try_from(u64::from(v)).unwrap();
    let legacy_spent: i64 = legacy.as_ref().map_or(0, |b| 1_000 * b.vin.len() as i64);
    let legacy_created: i64 = legacy
        .as_ref()
        .map_or(0, |b| b.vout.iter().map(|o| value(o.value())).sum());
    let pq_spent_value: i64 = pq.as_ref().map_or(0, |p| {
        pq_spent()[..p.inputs().len()]
            .iter()
            .map(|o| value(o.value()))
            .sum()
    });
    let pq_created: i64 = pq
        .as_ref()
        .map_or(0, |p| p.outputs().iter().map(|o| value(o.value())).sum());
    let spent = legacy_spent + pq_spent_value;
    let created = legacy_created + pq_created;
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = ZatBalance::const_from_i64(spent - created);
    fields.value_deltas.fee = ZatBalance::const_from_i64(created - spent);
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        LOCK_TIME,
        100u32.into(),
        legacy,
        None,
        None,
        None,
        fields,
        pq,
    )
    .expect("the vector's deltas balance")
    .freeze()
    .expect("a v7 transaction under NU8 can be identified")
}

/// The coinbase vector: the coinbase transaction of the block at height 3,000,001, paying
/// the block subsidy less the lockbox deposit to one PQ output.
fn coinbase() -> Transaction {
    const SUBSIDY: u64 = 156_250_000;
    const LOCKBOX: u64 = 18_750_000;
    let height = BlockHeight::from_u32(3_000_001);
    let paid = i64::try_from(SUBSIDY - LOCKBOX).unwrap();
    let mut fields = V7Fields {
        coinbase_bundle: Some(
            CoinbaseBundle::new(
                height,
                zat(SUBSIDY),
                vec![LockboxDeposit {
                    lockbox_id: LockboxId::DEFERRED_POOL,
                    value: zat(LOCKBOX),
                }],
                vec![],
                None,
            )
            .unwrap(),
        ),
        ..V7Fields::default()
    };
    fields.value_deltas.coinbase = ZatBalance::const_from_i64(paid);
    fields.value_deltas.transparent = ZatBalance::const_from_i64(-paid);
    let output = PqTxOut::new(zat(SUBSIDY - LOCKBOX), ParameterSet::Bonsai, [0x77; 32]);
    TransactionData::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        height,
        None,
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(vec![], vec![output])),
    )
    .expect("a coinbase transaction may pay a PQ output")
    .freeze()
    .expect("a v7 transaction under NU8 can be identified")
}

/// Checks that `tx`, built from its parts, has the pinned bytes, identifier and
/// commitment, reads back as itself and writes the same bytes again, and that the
/// envelope digests its bytes to the same identifier and commitment.
fn check_vector(tx: &Transaction, wire: &str, txid: &str, auth: &str) {
    let mut bytes = Vec::new();
    tx.write(&mut bytes).unwrap();
    check("tx", &bytes, wire);
    check("txid", tx.txid().as_ref(), txid);
    check("auth commitment", tx.auth_commitment().as_bytes(), auth);
    let parsed = read(wire).unwrap();
    assert_eq!(parsed.txid(), tx.txid());
    assert_eq!(parsed.transparent_bundle(), tx.transparent_bundle());
    assert_eq!(parsed.pq_parts(), tx.pq_parts());
    let mut rewritten = Vec::new();
    parsed.write(&mut rewritten).unwrap();
    check("rewritten tx", &rewritten, wire);
    let envelope = envelope(wire);
    assert_eq!(envelope.txid(|_| None).unwrap(), tx.txid());
    assert_eq!(
        envelope.auth_digest(|_| None).unwrap(),
        tx.auth_commitment()
    );
}

/// The legacy-only vector writes its empty PQ lists as two zero counts, before the lock
/// time. PQ parts with neither inputs nor outputs are dropped, and give the same bytes.
#[test]
fn the_legacy_only_vector_ends_with_empty_pq_lists() {
    let tx = transaction(None);
    check_vector(&tx, LEGACY_TX, LEGACY_TXID, LEGACY_AUTH_COMMITMENT);
    check_legacy_sighashes(&tx, &[], &LEGACY_SIGHASHES);
    assert_eq!(tx.pq_parts(), None);
    let empty = transaction(Some(PqParts::from_parts(vec![], vec![])));
    assert_eq!(empty.pq_parts(), None);
    assert_eq!(empty.txid(), tx.txid());

    let envelope = envelope(LEGACY_TX);
    let effect = envelope.effect_bundle(BundleType::TRANSPARENT).unwrap();
    assert!(
        effect
            .data
            .ends_with(&[&[0x00, 0x00][..], &LOCK_TIME.to_le_bytes()].concat())
    );
    assert_eq!(envelope.auth_bundles().len(), 1);
}

#[test]
fn the_mixed_vector_matches_its_digests() {
    let tx = transaction(Some(pq_parts()));
    check_vector(&tx, MIXED_TX, MIXED_TXID, MIXED_AUTH_COMMITMENT);

    let parts = tx
        .pq_parts()
        .expect("the vector carries PQ inputs and outputs");
    check(
        "PQ effects digest",
        parts_effects_digest(Some(parts)).as_bytes(),
        PQ_EFFECTS_DIGEST,
    );
    check(
        "PQ auth digest",
        parts_auth_digest(Some(parts)).as_bytes(),
        PQ_AUTH_DIGEST,
    );
    // The envelope digests the transparent payloads, PQ lists included, to the
    // digests the typed transaction commits to.
    let envelope = envelope(MIXED_TX);
    let effect = envelope.effect_bundle(BundleType::TRANSPARENT).unwrap();
    let auth = envelope.auth_bundle(BundleType::TRANSPARENT).unwrap();
    let effects_digest = bundle_digests::effects_digest(effect)
        .unwrap()
        .ok()
        .unwrap();
    check(
        "transparent effects digest",
        &effects_digest,
        TRANSPARENT_EFFECTS_DIGEST,
    );
    let auth_digest = bundle_digests::auth_digest(effect, auth)
        .unwrap()
        .ok()
        .unwrap();
    check(
        "transparent auth digest",
        &auth_digest,
        TRANSPARENT_AUTH_DIGEST,
    );

    check_pq_sighashes(&tx, &transparent_spent(), &PQ_SIGHASHES);
    check_legacy_sighashes(&tx, &pq_spent(), &MIXED_LEGACY_SIGHASHES);
}

/// Checks the digest that the signature of each legacy input of `tx` signs against
/// `expected`. Each legacy input spends [`transparent_spent`], and the PQ inputs spend
/// `pq_spent`, which the digest commits to.
fn check_legacy_sighashes(tx: &Transaction, pq_spent: &[PqTxOut], expected: &[&str]) {
    for (index, expected) in expected.iter().enumerate() {
        let digest = transparent_sighash(tx, index, &transparent_spent(), pq_spent)
            .expect("each legacy input has a digest");
        check(&format!("legacy sighash {index}"), &digest, expected);
    }
}

/// Checks the digest that each PQ input of `tx` signs against `expected`, both as the
/// signer computes it and as the verifier does after preparing the transaction once.
fn check_pq_sighashes(tx: &Transaction, transparent_spent: &[TxOut], expected: &[&str]) {
    let prepared = tx
        .prepare_pq_inputs(transparent_spent, &pq_spent())
        .expect("the vector's spent outputs match its inputs and delta");
    for (index, expected) in expected.iter().enumerate() {
        let digest = pq_sighash(tx, index, transparent_spent, &pq_spent())
            .expect("each PQ input has a digest");
        check(&format!("PQ sighash {index}"), &digest, expected);
        check(
            &format!("prepared PQ sighash {index}"),
            &prepared.input_digest(index).unwrap(),
            expected,
        );
    }
}

/// With PQ inputs and outputs and no legacy entries, the legacy digests are taken over
/// empty lists, and the transparent bundle is still present in both maps.
#[test]
fn the_pq_only_vector_matches_its_digests() {
    let tx = transaction_of(None, Some(pq_parts()));
    assert_eq!(tx.transparent_bundle(), None);
    check_vector(&tx, PQ_ONLY_TX, PQ_ONLY_TXID, PQ_ONLY_AUTH_COMMITMENT);
    let envelope = envelope(PQ_ONLY_TX);
    assert_eq!(envelope.auth_bundles().len(), 1);
    // The effecting payload starts with the two zero legacy counts.
    let effect = envelope.effect_bundle(BundleType::TRANSPARENT).unwrap();
    assert!(effect.data.starts_with(&[0x00, 0x00, 0x02]));
    check_pq_sighashes(&tx, &[], &PQ_ONLY_SIGHASHES);
}

/// With PQ outputs funded by a legacy input, and no PQ inputs, the legacy outputs
/// digest is taken over an empty list and the PQ authorizing digest over no records.
#[test]
fn the_pq_outputs_vector_matches_its_digests() {
    let tx = transaction_of(Some(legacy_input_only()), Some(pq_outputs_parts()));
    check_vector(
        &tx,
        PQ_OUTPUTS_TX,
        PQ_OUTPUTS_TXID,
        PQ_OUTPUTS_AUTH_COMMITMENT,
    );
    assert!(tx.pq_parts().unwrap().inputs().is_empty());
    check_legacy_sighashes(&tx, &[], &PQ_OUTPUTS_SIGHASHES);
    assert!(
        tx.prepare_pq_inputs(&transparent_spent(), &[]).is_ok(),
        "a transaction with PQ outputs and no PQ inputs still has its delta checked"
    );
}

/// `prepare_pq_inputs` checks the one transparent delta against every coin spent and
/// created, legacy and PQ: the honest coins pass, and a coin worth less or more than
/// the delta claims is refused.
#[test]
fn prepare_pq_inputs_checks_the_transparent_delta_over_both_kinds_of_coin() {
    let mixed = transaction(Some(pq_parts()));
    let pq_only = transaction_of(None, Some(pq_parts()));
    let legacy_worth = |value| vec![TxOut::new(zat(value), Script(Code(vec![0x51])))];
    let pq_worth = |first| {
        let spent = pq_spent();
        vec![
            PqTxOut::new(zat(first), spent[0].parameters(), *spent[0].commitment()),
            spent[1],
        ]
    };
    // The delta claims more than the coins actually spent are worth.
    for (tx, legacy, pq) in [
        (&mixed, legacy_worth(999), pq_spent()),
        (&mixed, transparent_spent(), pq_worth(699)),
        (&pq_only, vec![], pq_worth(699)),
        // And less.
        (&mixed, legacy_worth(1_001), pq_spent()),
        (&pq_only, vec![], pq_worth(701)),
    ] {
        assert_eq!(
            tx.prepare_pq_inputs(&legacy, &pq).err(),
            Some(PqInputError::TransparentDeltaMismatch)
        );
    }
}

/// A coinbase transaction paying a PQ output has no input, so its transparent effecting
/// data ends with that output, with no lock time, and it has no transparent authorizing
/// data. It passes the transaction rules.
#[test]
fn the_coinbase_vector_has_no_lock_time_or_authorizing_data() {
    let tx = coinbase();
    assert_eq!(tx.transparent_bundle(), None);
    check_vector(&tx, COINBASE_TX, COINBASE_TXID, COINBASE_AUTH_COMMITMENT);
    let envelope = envelope(COINBASE_TX);
    assert!(envelope.auth_bundles().is_empty());
    let effect = envelope.effect_bundle(BundleType::TRANSPARENT).unwrap();
    assert!(effect.data.ends_with(&[0x77; 32]));
    assert_eq!(tx.into_data().check_v7_transaction_rules(), Ok(()));
}

/// The v7 transaction rules count PQ inputs and outputs with the legacy ones, under one
/// transparent delta. Each vector passes, though the PQ-only one has no legacy entry and
/// the PQ-outputs one no legacy output. A PQ input with a null previous output fails, and
/// the delta is held to the value of the legacy and PQ outputs.
#[test]
fn the_transaction_rules_count_pq_inputs_and_outputs() {
    use crate::transaction::v7::TransactionRuleError as E;

    let rules = |legacy, pq, delta: Option<i64>| {
        let mut data = transaction_of(legacy, pq).into_data();
        // A given delta comes with no fee, so that the fee rules pass and the deltas
        // need not balance, which is checked last.
        if let Some(delta) = delta {
            let deltas = &mut data.v7.as_mut().unwrap().value_deltas;
            deltas.transparent = ZatBalance::const_from_i64(delta);
            deltas.fee = ZatBalance::zero();
        }
        data.check_v7_transaction_rules()
    };
    assert_eq!(rules(Some(legacy_bundle()), Some(pq_parts()), None), Ok(()));
    assert_eq!(rules(None, Some(pq_parts()), None), Ok(()));
    assert_eq!(
        rules(Some(legacy_input_only()), Some(pq_outputs_parts()), None),
        Ok(())
    );

    let null = PqParts::from_parts(
        vec![PqTxIn::from_parts(
            OutPoint::NULL,
            Script(Code(vec![0x51])),
            0,
        )],
        vec![],
    );
    assert_eq!(
        rules(Some(legacy_bundle()), Some(null), None),
        Err(E::NullPrevout)
    );

    // With inputs, the delta takes back at most the value of the legacy (500) and PQ
    // (1,000) outputs.
    assert_eq!(
        rules(Some(legacy_bundle()), Some(pq_parts()), Some(-1_501)),
        Err(E::TransparentDeltaMismatch)
    );
    // Without inputs, it is exactly minus the value of the PQ outputs (900). The other
    // rules still reject a transaction with no input, but not for its delta.
    assert_eq!(
        rules(None, Some(pq_outputs_parts()), Some(-900)),
        Err(E::NoInputs)
    );
    for delta in [-899, -901] {
        assert_eq!(
            rules(None, Some(pq_outputs_parts()), Some(delta)),
            Err(E::TransparentDeltaMismatch),
            "delta {delta}"
        );
    }
}

/// The format and scheme bytes follow the value. Format 0 with scheme 1 (Bonsai) is the
/// only defined pair, so an output naming another format or another scheme does not
/// decode.
#[test]
fn a_pq_output_with_an_undefined_format_or_scheme_does_not_decode() {
    let output = PqTxOut::new(zat(400), ParameterSet::Bonsai, [0x11; 32]);
    let mut wire = Vec::new();
    output.write(&mut wire).unwrap();
    assert_eq!(wire[8..10], [0, 1]);
    assert_eq!(PqTxOut::read(&wire[..]).unwrap(), output);
    for (at, byte) in [(8, 1), (9, 2)] {
        let mut undefined = wire.clone();
        undefined[at] = byte;
        assert!(
            PqTxOut::read(&undefined[..]).is_err(),
            "byte {at} set to {byte}"
        );
    }
}

/// The draft ZIP's worked example: 100 ZEC paid to the commitment of its example key's
/// single-key body encodes as these 42 bytes.
#[test]
fn the_draft_zip_worked_example_output_encodes_as_specified() {
    let commitment: [u8; 32] =
        hex::decode("40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303")
            .unwrap()
            .try_into()
            .unwrap();
    let output = PqTxOut::new(zat(100 * 100_000_000), ParameterSet::Bonsai, commitment);
    let mut wire = Vec::new();
    output.write(&mut wire).unwrap();
    assert_eq!(
        hex::encode(&wire),
        "00e40b5402000000000140ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
    );
    assert_eq!(wire.len(), PqTxOut::SERIALIZED_SIZE);
    assert_eq!(PqTxOut::read(&wire[..]).unwrap(), output);
}

/// PQ output `j` of a transaction whose transparent bundle has `n` legacy outputs is
/// the outpoint `(txid, n + j)`, so both kinds share one outpoint space with no
/// collision.
#[test]
fn pq_outputs_are_numbered_after_the_legacy_outputs() {
    let tx = transaction(Some(pq_parts()));
    let txid = tx.txid();
    let legacy_outputs = tx.transparent_bundle().unwrap().vout.len();
    assert_eq!(legacy_outputs, 2);
    let outpoints: Vec<_> = (0..tx.pq_parts().unwrap().outputs().len())
        .map(|j| pq_outpoint(txid, legacy_outputs, j).unwrap())
        .collect();
    let txid_bytes = <[u8; 32]>::try_from(hex::decode(MIXED_TXID).unwrap()).unwrap();
    assert_eq!(
        outpoints,
        [OutPoint::new(txid_bytes, 2), OutPoint::new(txid_bytes, 3)]
    );

    // Without legacy outputs the PQ outputs start at zero.
    assert_eq!(pq_output_index(0, 0), Some(0));
    // An index past an outpoint's 32 bits has no outpoint.
    assert_eq!(pq_output_index(u32::MAX as usize, 0), Some(u32::MAX));
    assert_eq!(pq_output_index(u32::MAX as usize, 1), None);
    assert_eq!(pq_output_index(usize::MAX, 1), None);
}

/// Prints the values to pin. Run it with `--ignored --nocapture` after a deliberate
/// change to the encoding or the digests.
#[cfg(feature = "std")]
#[test]
#[ignore]
fn print_vectors() {
    let print = |name: &str, bytes: &[u8]| std::println!("{name} {}", hex::encode(bytes));
    let mixed = transaction(Some(pq_parts()));
    for (name, tx) in [
        ("LEGACY", &transaction(None)),
        ("MIXED", &mixed),
        ("PQ_ONLY", &transaction_of(None, Some(pq_parts()))),
        (
            "PQ_OUTPUTS",
            &transaction_of(Some(legacy_input_only()), Some(pq_outputs_parts())),
        ),
        ("COINBASE", &coinbase()),
    ] {
        let mut wire = Vec::new();
        tx.write(&mut wire).unwrap();
        print(&format!("{name}_TX"), &wire);
        print(&format!("{name}_TXID"), tx.txid().as_ref());
        print(
            &format!("{name}_AUTH_COMMITMENT"),
            tx.auth_commitment().as_bytes(),
        );
    }
    let pq_only = transaction_of(None, Some(pq_parts()));
    let pq_outputs = transaction_of(Some(legacy_input_only()), Some(pq_outputs_parts()));
    for (name, tx, pq) in [
        ("LEGACY_SIGHASH", &transaction(None), vec![]),
        ("MIXED_LEGACY_SIGHASH", &mixed, pq_spent()),
        ("PQ_OUTPUTS_SIGHASH", &pq_outputs, vec![]),
    ] {
        print(
            name,
            &transparent_sighash(tx, 0, &transparent_spent(), &pq).unwrap(),
        );
    }
    for index in 0..2 {
        print(
            &format!("PQ_SIGHASH {index}"),
            &pq_sighash(&mixed, index, &transparent_spent(), &pq_spent()).unwrap(),
        );
        print(
            &format!("PQ_ONLY_SIGHASH {index}"),
            &pq_sighash(&pq_only, index, &[], &pq_spent()).unwrap(),
        );
    }
    let parts = mixed.pq_parts().unwrap();
    print(
        "PQ_EFFECTS_DIGEST",
        parts_effects_digest(Some(parts)).as_bytes(),
    );
    print("PQ_AUTH_DIGEST", parts_auth_digest(Some(parts)).as_bytes());
    let mut wire = Vec::new();
    mixed.write(&mut wire).unwrap();
    let envelope = Envelope::read(&wire[..]).unwrap();
    let effect = envelope.effect_bundle(BundleType::TRANSPARENT).unwrap();
    let auth = envelope.auth_bundle(BundleType::TRANSPARENT).unwrap();
    print(
        "TRANSPARENT_EFFECTS_DIGEST",
        &bundle_digests::effects_digest(effect)
            .unwrap()
            .ok()
            .unwrap(),
    );
    print(
        "TRANSPARENT_AUTH_DIGEST",
        &bundle_digests::auth_digest(effect, auth)
            .unwrap()
            .ok()
            .unwrap(),
    );
}
