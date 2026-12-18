//! The DHCP server of an interface (DESIGN §7 C3, §9.1; S08 network fingerprint).
//!
//! macOS: `ipconfig getoption <interface> server_identifier`, the DHCP server identifier
//! (option 54) of the interface's current lease. The tool exits with status 1 and prints nothing
//! when the interface has no DHCP lease (a static address, a VPN tunnel), which is reported as
//! `None`, not as a failure. Windows (`GetAdaptersInfo`) and Linux (lease files, NetworkManager)
//! follow in S23 and S24.

use std::net::IpAddr;

use super::Section;

/// The DHCP server that gave `interface` its current IPv4 lease. `Ok(None)`: no lease.
#[cfg(target_os = "macos")]
pub fn server(interface: &str) -> Section<Option<IpAddr>> {
    if !valid_interface_name(interface) {
        return Section::Failed {
            error: "invalid interface name".into(),
        };
    }
    match crate::process::output(
        "/usr/sbin/ipconfig",
        &["getoption", interface, "server_identifier"],
        crate::process::TOOL_TIMEOUT,
    ) {
        Ok((status, out)) if status.success() => match parse_server_identifier(&out) {
            Some(addr) => Section::Ok { value: Some(addr) },
            None => Section::Failed {
                error: "unexpected ipconfig output".into(),
            },
        },
        // Exit status 1 without output: the interface has no DHCP lease.
        Ok((status, out)) if status.code() == Some(1) && out.trim().is_empty() => {
            Section::Ok { value: None }
        }
        Ok((status, _)) => Section::Failed {
            error: format!("ipconfig exited with {status}"),
        },
        Err(e) => Section::Failed {
            error: e.to_string(),
        },
    }
}

/// Not implemented on this OS yet (S23, S24).
#[cfg(not(target_os = "macos"))]
pub fn server(_interface: &str) -> Section<Option<IpAddr>> {
    Section::Unsupported
}

/// Parses the output of `ipconfig getoption <interface> server_identifier`: one address.
pub fn parse_server_identifier(output: &str) -> Option<IpAddr> {
    let mut lines = output.lines().map(str::trim).filter(|l| !l.is_empty());
    let addr = lines.next()?.parse().ok()?;
    lines.next().is_none().then_some(addr)
}

/// An interface name that is safe to pass to a tool: short, ASCII letters and digits only.
pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 16 && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_one_address() {
        assert_eq!(
            parse_server_identifier("192.0.2.1\n"),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(parse_server_identifier(""), None);
        assert_eq!(parse_server_identifier("not an address\n"), None);
        assert_eq!(parse_server_identifier("192.0.2.1\n192.0.2.2\n"), None);
    }

    #[test]
    fn interface_names_are_checked() {
        assert!(valid_interface_name("en0"));
        assert!(!valid_interface_name(""));
        assert!(!valid_interface_name("-h"));
        assert!(!valid_interface_name("en0 x"));
    }

    #[test]
    fn reads_without_panicking() {
        // The real value is never asserted on.
        let _ = server("lo0");
    }
}
