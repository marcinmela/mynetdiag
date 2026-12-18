//! Result model of the spike: one row per capability, printed as a Markdown table.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;

/// What a check found. "Permitted" (the OS let us open the socket and send) and "observed" (an
/// answer came back) are kept apart: a hosted CI runner may permit a probe whose answer the
/// network then drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Permitted, and the expected answer was observed and attributed to the probe.
    Works,
    /// Permitted, but no answer was observed within the timeout: the network may be dropping it.
    NoAnswer,
    /// The OS refused with a permission error (EPERM / EACCES / WSAEACCES).
    NeedsPrivileges,
    /// The OS does not offer the socket type or option.
    Unsupported,
    /// Permitted, an answer came back, but it could not be attributed to the probe; or another
    /// error.
    Fails,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Works => "works",
            Status::NoAnswer => "no answer (permitted)",
            Status::NeedsPrivileges => "needs privileges",
            Status::Unsupported => "unsupported",
            Status::Fails => "fails",
        })
    }
}

#[derive(Debug, Clone)]
pub struct Row {
    pub id: &'static str,
    pub status: Status,
    pub detail: String,
}

impl Row {
    pub fn new(id: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            id,
            status,
            detail: detail.into(),
        }
    }

    /// A row for an OS error, classified as needing privileges, unsupported or failing.
    pub fn from_error(id: &'static str, step: &str, err: &io::Error) -> Self {
        Self::new(id, classify(err), format!("{step}: {}", describe(err)))
    }
}

const EPERM: i32 = 1;
const EACCES: i32 = 13;
// ENOPROTOOPT, EPROTONOSUPPORT, ESOCKTNOSUPPORT, EAFNOSUPPORT.
#[cfg(target_os = "macos")]
const UNSUPPORTED: &[i32] = &[42, 43, 44, 47];
#[cfg(target_os = "linux")]
const UNSUPPORTED: &[i32] = &[92, 93, 94, 97];
#[cfg(target_os = "windows")]
const UNSUPPORTED: &[i32] = &[
    10041, // WSAEPROTOTYPE
    10042, // WSAENOPROTOOPT
    10043, // WSAEPROTONOSUPPORT
    10044, // WSAESOCKTNOSUPPORT
    10045, // WSAEOPNOTSUPP
    10047, // WSAEAFNOSUPPORT
];
#[cfg(target_os = "windows")]
const WSAEACCES: i32 = 10013;

pub fn classify(err: &io::Error) -> Status {
    match err.raw_os_error() {
        Some(EPERM | EACCES) => Status::NeedsPrivileges,
        #[cfg(target_os = "windows")]
        Some(WSAEACCES) => Status::NeedsPrivileges,
        Some(code) if UNSUPPORTED.contains(&code) => Status::Unsupported,
        _ if err.kind() == io::ErrorKind::PermissionDenied => Status::NeedsPrivileges,
        _ => Status::Fails,
    }
}

/// `io::Error`'s `Display` already ends with "(os error N)" for OS errors.
pub fn describe(err: &io::Error) -> String {
    err.to_string()
}

/// Hides real addresses so that output can be pasted into issues and docs. Probe targets are
/// public resolvers or documentation ranges, so they are shown as they are.
#[derive(Debug, Clone, Copy)]
pub struct Redactor {
    pub show_addresses: bool,
    pub target: Ipv4Addr,
}

impl Redactor {
    pub fn addr(&self, addr: Ipv4Addr) -> String {
        if self.show_addresses || addr == self.target {
            return addr.to_string();
        }
        let class = if addr.is_private() || addr.is_loopback() || addr.is_link_local() {
            "private"
        } else if is_documentation(addr) {
            return addr.to_string();
        } else if addr.octets()[0] == 100 && addr.octets()[1] & 0xc0 == 64 {
            "shared/CGNAT"
        } else {
            "public"
        };
        format!("<{class} address>")
    }
}

/// RFC 5737 documentation ranges, used by the network-namespace lab.
pub fn is_documentation(addr: Ipv4Addr) -> bool {
    matches!(
        addr.octets(),
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
    )
}

pub fn print_table(rows: &[Row]) {
    println!("| Capability | Result | Detail |");
    println!("|---|---|---|");
    for row in rows {
        println!(
            "| `{}` | {} | {} |",
            row.id,
            row.status,
            row.detail.replace('|', "\\|")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_errors_are_classified() {
        let eperm = io::Error::from_raw_os_error(EPERM);
        assert_eq!(classify(&eperm), Status::NeedsPrivileges);
        let other = io::Error::other("boom");
        assert_eq!(classify(&other), Status::Fails);
        let unsupported = io::Error::from_raw_os_error(UNSUPPORTED[0]);
        assert_eq!(classify(&unsupported), Status::Unsupported);
    }

    #[test]
    fn redactor_hides_real_addresses_only() {
        let r = Redactor {
            show_addresses: false,
            target: Ipv4Addr::new(9, 9, 9, 9),
        };
        assert_eq!(r.addr(Ipv4Addr::new(9, 9, 9, 9)), "9.9.9.9");
        assert_eq!(r.addr(Ipv4Addr::new(10, 1, 2, 3)), "<private address>");
        assert_eq!(
            r.addr(Ipv4Addr::new(100, 64, 0, 1)),
            "<shared/CGNAT address>"
        );
        assert_eq!(r.addr(Ipv4Addr::new(198, 51, 100, 1)), "198.51.100.1");
        assert_eq!(r.addr(Ipv4Addr::new(8, 8, 4, 4)), "<public address>");
        let shown = Redactor {
            show_addresses: true,
            ..r
        };
        assert_eq!(shown.addr(Ipv4Addr::new(10, 1, 2, 3)), "10.1.2.3");
    }
}
