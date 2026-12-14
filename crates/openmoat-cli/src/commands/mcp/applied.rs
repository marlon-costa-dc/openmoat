//! What `openmoat mcp wrap` or `unwrap` did, and the exit code it comes to.

use crate::exit::Code;

/// What a wrap or unwrap did.
#[derive(Debug, Clone, Copy)]
pub(in crate::commands) struct Applied {
    pub(super) done: usize,
    pub(super) by_hand: usize,
    /// Named and left as they are: a definition OpenMoat cannot put behind
    /// the proxy, or one with a change nobody accepted.
    pub(super) left: usize,
}

impl Applied {
    /// Every server handled, those left to set by hand or left as they are
    /// (each named, with why) included.
    pub(in crate::commands) fn total(self) -> usize {
        self.done + self.by_hand + self.left
    }

    /// Asked for by name and not done (left to set by hand, or left as it
    /// is): what was asked was not done. A sweep of every server goes on past
    /// such a server and succeeds.
    pub(super) fn code(self, names: &[String]) -> Code {
        if self.by_hand + self.left > 0 && !names.is_empty() {
            Code::Usage
        } else {
            Code::Ok
        }
    }
}
