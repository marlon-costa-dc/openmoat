//! A witness for tests (ADR-142): C2SP `tlog-witness`'s `add-checkpoint`
//! over one log, as a function from the request body to the answer, so a
//! test can run it in memory or behind a loopback listener. It checks what a
//! real witness checks: the log's signature, the old size against the one it
//! holds (`409` and that size when they differ), and the consistency proof
//! (`422` when it does not verify).

use ring::signature::Ed25519KeyPair;

use crate::checkpoint::{cosignature_line, unbase64};
use crate::{Checkpoint, VerifierKey, WitnessKey, verify_consistency};

/// One witness, one log.
pub struct TestWitness {
    pair: Ed25519KeyPair,
    key: WitnessKey,
    log: VerifierKey,
    size: u64,
    root: [u8; 32],
    /// Every request body received, as received.
    pub requests: Vec<String>,
}

impl std::fmt::Debug for TestWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestWitness")
            .field("name", &self.key.name())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl TestWitness {
    /// A witness named `name` whose Ed25519 seed is `seed`, which knows the
    /// log `log` signs, and has cosigned nothing of it.
    ///
    /// # Panics
    ///
    /// When `seed` is not an Ed25519 key (never: every 32 bytes are one).
    #[must_use]
    pub fn new(seed: &[u8; 32], name: &str, log: VerifierKey) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).expect("an Ed25519 seed");
        let public: [u8; 32] = ring::signature::KeyPair::public_key(&pair)
            .as_ref()
            .try_into()
            .expect("32 bytes");
        Self {
            key: WitnessKey::new(name, public),
            pair,
            log,
            size: 0,
            root: crate::root_of(&[]),
            requests: Vec::new(),
        }
    }

    /// The witness's public key, as a person would configure it.
    #[must_use]
    pub fn key(&self) -> &WitnessKey {
        &self.key
    }

    /// The size this witness cosigned last.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// This witness's cosignature line on the checkpoint text `body` at
    /// `time`, without any check: what a test forges or replays from.
    #[must_use]
    pub fn cosign(&self, body: &str, time: u64) -> String {
        cosignature_line(&self.pair, &self.key, body, time)
    }

    /// Answer an `add-checkpoint` request body at `time`: the status and the
    /// body of the answer.
    pub fn add_checkpoint(&mut self, request: &str, time: u64) -> (u16, String) {
        self.requests.push(request.to_owned());
        let Some((head, note)) = request.split_once("\n\n") else {
            return (400, "no blank line\n".to_owned());
        };
        let mut lines = head.lines();
        let Some(old) = lines
            .next()
            .and_then(|l| l.strip_prefix("old "))
            .and_then(|n| n.parse::<u64>().ok())
        else {
            return (400, "no old size\n".to_owned());
        };
        let proof: Option<Vec<[u8; 32]>> = lines
            .map(|l| unbase64(l).and_then(|raw| raw.try_into().ok()))
            .collect();
        let Some(proof) = proof.filter(|p| p.len() <= crate::MAX_PROOF) else {
            return (400, "a proof line is not a hash\n".to_owned());
        };
        let Ok(checkpoint) = Checkpoint::open(note, &self.log) else {
            return (403, "no valid signature by the log's key\n".to_owned());
        };
        if old > checkpoint.size {
            return (400, "old size beyond the checkpoint\n".to_owned());
        }
        if old != self.size {
            return (409, format!("{}\n", self.size));
        }
        if old == 0 && !proof.is_empty() {
            return (422, "a proof from 0\n".to_owned());
        }
        if verify_consistency(
            (self.size, self.root),
            (checkpoint.size, checkpoint.root),
            &proof,
        )
        .is_err()
        {
            return (422, "not consistent\n".to_owned());
        }
        self.size = checkpoint.size;
        self.root = checkpoint.root;
        (200, format!("{}\n", self.cosign(&checkpoint.body(), time)))
    }
}
