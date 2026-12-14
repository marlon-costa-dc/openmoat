//! Consistency proofs and witness cosignatures (ADR-142): proofs from every
//! size to every larger one verify and nothing else does; a cosignature
//! verifies only with its witness's key, over its checkpoint.

use super::*;
use crate::testing::TestWitness;

fn leaves(n: u64) -> Vec<[u8; 32]> {
    (1..=n)
        .map(|i| unhex::<32>(&leaf_hash(i)).unwrap())
        .collect()
}

fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    reference_root(leaves)
}

#[test]
fn a_proof_from_every_size_to_every_larger_one_verifies() {
    let all = leaves(40);
    for n in 0..=40usize {
        let new = (n as u64, root(&all[..n]));
        for m in 0..=n {
            let proof = consistency_proof(&all[..n], m as u64).unwrap();
            assert!(proof.len() <= MAX_PROOF);
            let old = (m as u64, root(&all[..m]));
            assert_eq!(verify_consistency(old, new, &proof), Ok(()), "{m} -> {n}");
            assert_eq!(root_of(&all[..n]), new.1);
        }
    }
}

#[test]
fn a_proof_for_a_shrunk_or_forked_log_is_refused() {
    let all = leaves(24);
    for n in 2..=24usize {
        for m in 1..n {
            let proof = consistency_proof(&all[..n], m as u64).unwrap();
            let (old, new) = ((m as u64, root(&all[..m])), (n as u64, root(&all[..n])));
            // Shrunk: the "new" tree is the smaller one.
            assert!(verify_consistency(new, old, &proof).is_err(), "{n} -> {m}");
            // Forked: one event the old tree covers is different in the new log.
            let mut forked = all[..n].to_vec();
            forked[m - 1][0] ^= 1;
            let fork_proof = consistency_proof(&forked, m as u64).unwrap();
            assert!(
                verify_consistency(old, (n as u64, root(&forked)), &fork_proof).is_err(),
                "a fork at {m} of {n}"
            );
            // A proof that was changed, cut short or lengthened.
            for at in 0..proof.len() {
                let mut bad = proof.clone();
                bad[at][31] ^= 0x80;
                assert!(verify_consistency(old, new, &bad).is_err());
            }
            assert!(verify_consistency(old, new, &proof[..proof.len() - 1]).is_err());
            let mut longer = proof.clone();
            longer.push([0; 32]);
            assert!(verify_consistency(old, new, &longer).is_err());
        }
    }
    // One size, two roots: a rewrite with no growth.
    let a = (5, root(&all[..5]));
    let b = (5, root(&all[1..6]));
    assert!(verify_consistency(a, b, &[]).is_err());
    assert!(verify_consistency(a, a, &[]).is_ok());
    // A proof from the empty tree is empty, and one of a log shorter than
    // the old size cannot be made.
    assert!(verify_consistency((0, root(&[])), a, &[[0; 32]]).is_err());
    assert!(consistency_proof(&all[..3], 4).is_err());
}

#[test]
fn a_witness_key_is_a_c2sp_cosigner_vkey() {
    let witness = TestWitness::new(&[5; 32], "witness.example/w1", key(1).verifier().clone());
    let shown = witness.key().to_string();
    assert!(shown.starts_with("witness.example/w1+"), "{shown}");
    assert_eq!(WitnessKey::parse(&shown).unwrap(), *witness.key());
    let (name, rest) = shown.split_once('+').unwrap();
    let (_, b64) = rest.split_once('+').unwrap();
    assert!(WitnessKey::parse(&format!("{name}+00000000+{b64}")).is_err());
    assert!(
        WitnessKey::parse(&format!("other+{rest}")).is_err(),
        "the id covers the name"
    );
    assert!(WitnessKey::parse(&format!(" +{rest}")).is_err());
    // A log's key (type 0x01) is not a cosigner's.
    let log_key = key(1).verifier().to_string();
    assert!(WitnessKey::parse(&log_key).is_err());
    assert!(witness.key().fingerprint().starts_with("SHA256:"));
}

#[test]
fn a_cosignature_verifies_only_with_its_witness_key_over_its_checkpoint() {
    let log = key(7);
    let note = log.sign(&checkpoint_of(&log, 5)).unwrap();
    let mut witness = TestWitness::new(&[5; 32], "witness.example/w1", log.verifier().clone());
    let request = add_checkpoint_request(0, &[], &note).unwrap();
    let (status, answer) = witness.add_checkpoint(&request, 1_700_000_000);
    assert_eq!(status, 200, "{answer}");
    let lines = cosignature_lines(&answer).unwrap();
    let cosigned = with_cosignatures(&note, &lines);
    assert_eq!(with_cosignatures(&cosigned, &lines), cosigned, "added once");
    // The log's own signature still opens it.
    Checkpoint::open(&cosigned, log.verifier()).unwrap();
    let keys = [witness.key().clone()];
    assert_eq!(
        cosignatures(&cosigned, &keys).unwrap(),
        [Cosignature::Verified {
            witness: "witness.example/w1".into(),
            time: 1_700_000_000
        }]
    );

    // Another key under the same name: its id differs, so the line is not
    // that witness's, and nothing verifies.
    let impostor = TestWitness::new(&[6; 32], "witness.example/w1", log.verifier().clone());
    assert_eq!(
        cosignatures(&cosigned, &[impostor.key().clone()]).unwrap(),
        []
    );
    // A line by the impostor that claims the real key's id: forged.
    let forged_line = impostor.cosign(&checkpoint_of(&log, 5).body(), 1_700_000_000);
    let (prefix, blob) = forged_line.rsplit_once(' ').unwrap();
    let mut raw = unbase64(blob).unwrap();
    let real = unbase64(lines[0].rsplit_once(' ').unwrap().1).unwrap();
    raw[..4].copy_from_slice(&real[..4]);
    let forged = with_cosignatures(&note, &[format!("{prefix} {}", base64(&raw))]);
    assert_eq!(
        cosignatures(&forged, &keys).unwrap(),
        [Cosignature::Forged {
            witness: "witness.example/w1".into()
        }]
    );
    // A real cosignature moved onto another checkpoint, or with another time.
    let other = log.sign(&checkpoint_of(&log, 6)).unwrap();
    let moved = with_cosignatures(&other, &lines);
    assert!(matches!(
        cosignatures(&moved, &keys).unwrap()[..],
        [Cosignature::Forged { .. }]
    ));
    let mut retimed = real.clone();
    retimed[11] ^= 1;
    let retimed = with_cosignatures(&note, &[format!("{prefix} {}", base64(&retimed))]);
    assert!(matches!(
        cosignatures(&retimed, &keys).unwrap()[..],
        [Cosignature::Forged { .. }]
    ));
    // An answer that is not signature lines is refused.
    assert!(cosignature_lines("").is_err());
    assert!(cosignature_lines("ok\n").is_err());
    assert!(cosignature_lines(&format!("{}\n", lines[0]).repeat(MAX_COSIGNATURES + 1)).is_err());
}

#[test]
fn the_request_is_the_old_size_the_proof_and_the_note_only() {
    let log = key(7);
    let note = log.sign(&checkpoint_of(&log, 5)).unwrap();
    let proof = [[1u8; 32], [2u8; 32]];
    let body = add_checkpoint_request(3, &proof, &note).unwrap();
    assert_eq!(
        body,
        format!(
            "old 3\n{}\n{}\n\n{note}",
            base64(&[1; 32]),
            base64(&[2; 32])
        )
    );
    assert!(add_checkpoint_request(3, &[[0; 32]; MAX_PROOF + 1], &note).is_err());
}

#[test]
fn the_test_witness_cosigns_growth_and_refuses_a_rewrite_or_a_cut() {
    let log = key(7);
    let all = leaves(12);
    let note_of = |n: usize, leaves: &[[u8; 32]]| {
        log.sign(&Checkpoint {
            origin: log.verifier().name().to_owned(),
            size: n as u64,
            root: root(&leaves[..n]),
        })
        .unwrap()
    };
    let mut witness = TestWitness::new(&[5; 32], "w", log.verifier().clone());
    let send = |w: &mut TestWitness, old: u64, leaves: &[[u8; 32]], n: usize| {
        let proof = consistency_proof(&leaves[..n], old).unwrap();
        w.add_checkpoint(
            &add_checkpoint_request(old, &proof, &note_of(n, leaves)).unwrap(),
            1,
        )
    };
    assert_eq!(send(&mut witness, 0, &all, 5).0, 200);
    // From an old size the witness does not hold: it says which it holds.
    assert_eq!(send(&mut witness, 0, &all, 9), (409, "5\n".to_owned()));
    assert_eq!(send(&mut witness, 5, &all, 9).0, 200);
    assert_eq!(witness.size(), 9);
    // Event 3 rewritten: no proof from 9 leads to the rewritten log.
    let mut rewritten = all.clone();
    rewritten[2][0] ^= 1;
    assert_eq!(send(&mut witness, 9, &rewritten, 12).0, 422);
    // A log cut to 7 cannot be sent from 9.
    assert_eq!(send(&mut witness, 7, &all, 7).0, 409);
    assert!(consistency_proof(&all[..7], 9).is_err());
    // A checkpoint another key signed is not this log's.
    let other = key(8);
    let theirs = other.sign(&checkpoint_of(&other, 12)).unwrap();
    let request = add_checkpoint_request(9, &[], &theirs).unwrap();
    assert_eq!(witness.add_checkpoint(&request, 1).0, 403);
    assert_eq!(witness.size(), 9, "nothing refused was kept");
}
