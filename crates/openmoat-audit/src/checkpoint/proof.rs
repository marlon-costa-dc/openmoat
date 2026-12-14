//! Consistency proofs between two sizes of the checkpoint tree (RFC 9162
//! §2.1.4, the same as RFC 6962 §2.1.2): the hashes that show the tree of the
//! first `old` leaves is the start of the tree of `new` leaves, so the log
//! only grew between two checkpoints.
//!
//! A C2SP `tlog-witness` witness asks for one from the size it cosigned last
//! to the size of the checkpoint it is sent, and refuses to cosign when the
//! proof does not verify: a log rewritten or cut below what the witness saw
//! cannot make one (ADR-142).

use sha2::{Digest as _, Sha256};

use super::CheckpointError;
use super::merkle::{leaf, node};

/// The most proof hashes `tlog-witness` allows in a request: one per level of
/// a tree of up to 2^63 leaves.
pub const MAX_PROOF: usize = 63;

/// The Merkle tree hash of `leaves` (raw leaf data, RFC 6962 §2.1).
fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => Sha256::digest(b"").into(),
        [one] => leaf(one),
        _ => {
            let k = split(leaves.len());
            node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// The largest power of two smaller than `n` (n > 1).
fn split(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// The consistency proof from the tree of the first `old` of `leaves` to the
/// tree of all of them (`PROOF(m, D[n])`, RFC 9162 §2.1.4.1). Empty when `old`
/// is 0 or the whole tree.
pub fn consistency_proof(leaves: &[[u8; 32]], old: u64) -> Result<Vec<[u8; 32]>, CheckpointError> {
    let old = usize::try_from(old)
        .ok()
        .filter(|old| *old <= leaves.len())
        .ok_or_else(|| {
            CheckpointError::Inconsistent(format!(
                "the log holds {} chained events, fewer than the {old} the witness cosigned",
                leaves.len()
            ))
        })?;
    let mut proof = Vec::new();
    if old > 0 {
        subproof(old, leaves, true, &mut proof);
    }
    Ok(proof)
}

fn subproof(m: usize, leaves: &[[u8; 32]], whole: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !whole {
            out.push(mth(leaves));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, &leaves[..k], whole, out);
        out.push(mth(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(mth(&leaves[..k]));
    }
}

/// Check that `proof` shows the tree of size `old.0` and root `old.1` is the
/// start of the tree of size `new.0` and root `new.1` (RFC 9162 §2.1.4.2).
pub fn verify_consistency(
    old: (u64, [u8; 32]),
    new: (u64, [u8; 32]),
    proof: &[[u8; 32]],
) -> Result<(), CheckpointError> {
    let bad = |why: &str| Err(CheckpointError::Inconsistent(why.to_owned()));
    let ((m, old_root), (n, new_root)) = (old, new);
    if m > n {
        return bad("the new tree is smaller than the old one: the log was cut");
    }
    if proof.len() > MAX_PROOF {
        return bad("the proof is longer than any tree needs");
    }
    if m == n {
        if !proof.is_empty() {
            return bad("two trees of one size need no proof");
        }
        if old_root != new_root {
            return bad("two trees of one size have different roots: the log was rewritten");
        }
        return Ok(());
    }
    if m == 0 {
        // Every tree starts with the empty one.
        return if proof.is_empty() {
            Ok(())
        } else {
            bad("a proof from the empty tree must be empty")
        };
    }
    let mut path: Vec<[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        path.push(old_root);
    }
    path.extend_from_slice(proof);
    let Some((&first, rest)) = path.split_first() else {
        return bad("no proof was given");
    };
    let (mut fn_, mut sn) = (m - 1, n - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (first, first);
    for c in rest {
        if sn == 0 {
            return bad("the proof is longer than the trees need");
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if fr != old_root || sr != new_root || sn != 0 {
        return bad(
            "the proof does not lead from the old root to the new one: the events the old tree \
             covers were changed, or the log forked",
        );
    }
    Ok(())
}

/// The root of the tree of `leaves`: what [`consistency_proof`] proves
/// against, so the caller can check it is the checkpoint's.
#[must_use]
pub fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    mth(leaves)
}
