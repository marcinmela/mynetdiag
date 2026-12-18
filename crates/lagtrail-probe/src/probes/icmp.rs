//! ICMP echo (ping). The mechanism differs per OS (ADR 004) and lives in [`crate::sys`]:
//! macOS sends through the per-process ICMP listener, Linux uses a ping socket per probe,
//! Windows calls `IcmpSendEcho2` on a blocking thread.

use super::{Ctx, Outcome};
use crate::sys;

/// Payload of `len` bytes: a recognisable pattern (`lagtrail` repeated).
pub(crate) fn payload(len: u16) -> Vec<u8> {
    b"lagtrail-"
        .iter()
        .copied()
        .cycle()
        .take(usize::from(len))
        .collect()
}

pub(crate) async fn probe(ctx: &Ctx<'_>, payload_len: u16) -> Outcome {
    sys::icmp_echo(ctx, &payload(payload_len)).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn payload_has_the_requested_length() {
        assert_eq!(super::payload(0), b"");
        assert_eq!(super::payload(12), b"lagtrail-lag");
    }
}
