//! What a host does with a `review` (and a `defer`), and the one place a `review`
//! or `defer` is turned into what the host can act on ([`answer`], [`decided`]).

use openmoat_core::{Decision, Verdict};

use super::HostSpec;
use crate::HookEvent;

/// How a person approves a call a host could not prompt about. Every host that
/// receives a `review` as a `deny` ends its reason with this.
const HOW_TO_APPROVE: &str = "run `openmoat` to approve it, or `openmoat allow --last` (this session) \
     or `openmoat allow --last --always`, then retry";

/// What a host does with a `review` (and a `defer`, ADR-025) on a tool hook.
#[derive(Debug)]
#[non_exhaustive]
pub struct Reviews {
    /// On [`HookEvent::PreToolUse`]: `None` when the host puts the question to a
    /// person, else why it cannot, which the `deny` it receives instead says.
    pub on_pre_tool_use: Option<&'static str>,
    /// The same for [`HookEvent::PreToolUseNoPrompt`].
    pub on_no_prompt: Option<&'static str>,
    /// Whether a `defer` on [`HookEvent::PreToolUseNoPrompt`] is a `review`: the
    /// host has no flow of its own there that decides.
    pub defer_is_review_on_no_prompt: bool,
    /// The verdict for a tool OpenMoat does not govern: `defer`, so the host
    /// decides it as if no hook had answered, or `allow` where the host's hooks
    /// have no "no decision" (Cursor).
    pub ungoverned: Verdict,
    /// Whether a `review` for a tainted session's protected write tells the
    /// person that `openmoat allow --last` stops the reviews in this session.
    pub allow_last_hint: bool,
    /// The values of the payload's permission mode in which no question
    /// reaches a person: a call in one is [`HookEvent::PreToolUseNoPrompt`].
    pub prompt_free_modes: &'static [&'static str],
    /// The values of the payload's permission mode in which a call the hook
    /// defers runs with no person asked (ADR-102): the call is
    /// [`HookRequest::unattended`](crate::HookRequest::unattended). A mode
    /// that refuses what it would ask about (Claude Code's `dontAsk`) is not
    /// one: there a deferred call does not run.
    pub unattended_modes: &'static [&'static str],
    /// The values of the payload's permission mode in which the host runs a
    /// deferred file edit, and a shell command whose program is one of
    /// [`Self::edit_mode_commands`], unasked, and asks before anything else
    /// (Claude Code's `acceptEdits`): such a call is
    /// [`HookRequest::unattended`](crate::HookRequest::unattended), and its
    /// review is still put to the person.
    pub edit_modes: &'static [&'static str],
    /// The programs [`Self::edit_modes`] run unasked.
    pub edit_mode_commands: &'static [&'static str],
    /// How to tell, outside the payload, that the host would approve a
    /// `review` without a person seeing it; a call then is
    /// [`HookEvent::PreToolUseNoPrompt`]. `None` for a host whose payload says
    /// it, or whose reviews always reach a person.
    pub unseen: Option<Unseen>,
    /// What the host's documentation says of its modes in which no person is
    /// asked, for the "When no one is asked" tables (ADR-134).
    pub modes: Modes,
}

/// A host's modes in which a call runs, or a `review` is approved, with no
/// person asked, as its documentation states them (ADR-134). What the hook is
/// shown of them is in [`Reviews::prompt_free_modes`],
/// [`Reviews::unattended_modes`], [`Reviews::edit_modes`] and
/// [`Reviews::unseen`]; this names the rest and the sources.
#[derive(Debug)]
#[non_exhaustive]
pub struct Modes {
    /// What else the payload says that tells the hook no person is asked,
    /// besides a permission mode (pi's `hasUI`); `None` when nothing else.
    pub payload: Option<&'static str>,
    /// The modes, flags and settings the hook is not shown: a call OpenMoat
    /// defers runs there with no one asked, and where the host approves
    /// reviews itself, so does a `review`. Empty when there is none.
    pub not_shown: &'static str,
    /// The host's documentation or source the facts come from.
    pub sources: &'static [&'static str],
    /// A setting of the hook file that makes the host refuse such a mode,
    /// which `openmoat doctor` recommends while it is not set; `None` when
    /// the host has none.
    pub refusal: Option<Refusal>,
}

/// A setting that refuses a mode the hook is not shown ([`Modes::refusal`]).
#[derive(Debug)]
#[non_exhaustive]
pub struct Refusal {
    /// The setting as a person writes it (`security.disableYoloMode: true`).
    pub setting: &'static str,
    /// What it refuses, for the recommendation.
    pub refuses: &'static str,
    /// Whether the parsed hook file sets it.
    pub set: fn(&serde_json::Value) -> bool,
}

impl Modes {
    /// No mode known, no source.
    pub const NONE: Modes = Modes {
        payload: None,
        not_shown: "",
        sources: &[],
        refusal: None,
    };
}

/// What the hook's process can see that makes a host approve a `review` unseen
/// ([`Reviews::unseen`]): the CLI checks it before answering a call.
#[derive(Debug)]
#[non_exhaustive]
pub struct Unseen {
    /// Variables of the hook's environment that do it when set to `1`,
    /// `true`, `yes` or `on`, in any case.
    pub env: &'static [&'static str],
    /// Variables of the hook's environment that do it when set to the value
    /// beside them, in any case (goose's `GOOSE_MODE=auto`).
    pub env_values: &'static [(&'static str, &'static str)],
    /// A file of the configuration directory to read for [`Self::config`] in
    /// place of the hook file (Antigravity CLI's `settings.json`, beside no
    /// hook); `None` reads the hook file. A file that is not there holds no
    /// such setting.
    pub file: Option<&'static str>,
    /// The setting of that file, parsed, that does it, which returns `None`
    /// when no setting there does; `None` when no file is read at all.
    pub config: Option<fn(&serde_json::Value) -> Option<&'static str>>,
}

impl Unseen {
    /// Whether `value`, a variable's, is one [`Self::env`] counts.
    #[must_use]
    pub fn truthy(value: &str) -> bool {
        ["1", "true", "yes", "on"]
            .iter()
            .any(|t| value.trim().eq_ignore_ascii_case(t))
    }

    /// Whether the variables `get` reads hold one of [`Self::env`] or
    /// [`Self::env_values`].
    #[must_use]
    pub fn env_holds(&self, get: &dyn Fn(&str) -> Option<String>) -> bool {
        self.env
            .iter()
            .any(|name| get(name).is_some_and(|value| Self::truthy(&value)))
            || self.env_values.iter().any(|(name, wanted)| {
                get(name).is_some_and(|value| value.trim().eq_ignore_ascii_case(wanted))
            })
    }
}

impl Reviews {
    /// The value the reviews of a host spec take for every field they do not
    /// name: the host prompts on every tool hook, an ungoverned tool is a
    /// `defer`, no `allow --last` hint, no prompt-free modes and nothing
    /// else that approves a review unseen.
    pub const BASE: Reviews = Reviews {
        on_pre_tool_use: None,
        on_no_prompt: None,
        defer_is_review_on_no_prompt: false,
        ungoverned: Verdict::Defer,
        allow_last_hint: false,
        prompt_free_modes: &[],
        unattended_modes: &[],
        edit_modes: &[],
        edit_mode_commands: &[],
        unseen: None,
        modes: Modes::NONE,
    };
}

/// The decision to record for `event` on the host `spec` describes. A `defer`
/// needs a host flow that decides by itself; where there is none, OpenMoat
/// holds the call for review itself: the `review` is recorded, and [`answer`]
/// sends it as a deny that says how to approve it.
pub(crate) fn decided(spec: &HostSpec, event: &HookEvent, mut decision: Decision) -> Decision {
    if spec.reviews.defer_is_review_on_no_prompt
        && *event == HookEvent::PreToolUseNoPrompt
        && decision.verdict == Verdict::Defer
    {
        decision.verdict = Verdict::Review;
    }
    decision
}

/// The decision as the host `spec` describes has to receive it. Where the host
/// cannot prompt, a `review` reaches it as a `deny` that says how to approve it; the
/// audit log keeps the `review`, which is what `moat allow --last` looks for.
pub(crate) fn answer(spec: &HostSpec, event: &HookEvent, decision: &Decision) -> Decision {
    let why = match event {
        HookEvent::PreToolUse => spec.reviews.on_pre_tool_use,
        // A host that cannot prompt on its tool hook cannot in a mode that
        // asks no one either (goose and GitHub Copilot CLI read from
        // `Reviews::unseen`).
        HookEvent::PreToolUseNoPrompt => spec.reviews.on_no_prompt.or(spec.reviews.on_pre_tool_use),
        HookEvent::ConfigChange { .. }
        | HookEvent::SessionStart { .. }
        | HookEvent::SessionEnd { .. }
        | HookEvent::PostToolUse { .. } => None,
    };
    let mut answer = decision.clone();
    if let Some(why) = why
        && decision.verdict == Verdict::Review
    {
        answer.verdict = Verdict::Deny;
        // A block message says how to approve on its `next` line (ADR-059).
        match &mut answer.notice {
            Some(notice) => notice.unasked = Some(why.to_owned()),
            None => answer.reasons.push(format!(
                "this needs your approval and {why}: {HOW_TO_APPROVE}"
            )),
        }
    }
    answer
}
