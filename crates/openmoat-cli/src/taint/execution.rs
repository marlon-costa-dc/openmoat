// Copyright 2026 Datacosmos.
// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Marlon Costa <marlon.costa@datacosmos.com.br>
//! Which calls may have executed, using the host response and its audit receipt.

use openmoat_audit::{Event, REFUSED_REVIEW_REASON};
use openmoat_core::{Decision, Verdict};
use openmoat_hosts::{HookEvent, Host};

/// Whether a call decided `verdict` may have run: it was allowed, or it was held
/// for review by a host that can prompt for this event. History uses the
/// refusal recorded with each review, never the current host's mode.
/// A person may have declined a review; that is not recorded, so it counts as run.
pub(crate) fn ran(host: Host, event: &HookEvent, verdict: Verdict) -> bool {
    host.answer(event, &Decision::new(verdict)).verdict != Verdict::Deny
}

/// Whether a recorded call may have run, using its own refusal receipt.
/// No receipt means an older review remains a possible execution.
pub(crate) fn recorded_ran(host: Host, event: &Event) -> bool {
    let refused = event.verdict == Verdict::Review
        && event
            .reasons
            .iter()
            .any(|reason| reason == REFUSED_REVIEW_REASON);
    !refused && ran(host, &HookEvent::PreToolUse, event.verdict)
}
