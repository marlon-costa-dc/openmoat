//! Inside a tunnel `openmoat proxy` decrypts (ADR-043, ADR-141 §4), the agent
//! sends any bytes and the host answers with any bytes. This runs the proxy's
//! own plaintext exchange on both (`openmoat_proxy::fuzzing`): the request head
//! inside the tunnel and its `Host` against the CONNECT host, the leak check,
//! the request rules, the secret's `allow` rules, chunked and sized bodies,
//! one request per tunnel, and the answer's search for brokered values. It
//! must not panic, and `fuzzing::check` asserts what must hold whatever was
//! sent. The input's first byte sets the request rule and the taint, the next
//! two the length of the agent's bytes; the rest is the host's answer.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    openmoat_proxy::fuzzing::check(data);
});
