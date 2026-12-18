//! Whether the connection is metered (DESIGN §10.2: monitors pause on a metered connection;
//! S15, ADR 019).
//!
//! - **macOS:** Network.framework's path monitor: `nw_path_is_expensive` (a phone hotspot,
//!   cellular) or `nw_path_is_constrained` (Low Data Mode). The monitor starts on first use and
//!   keeps the latest path in an atomic; it lives for the rest of the process.
//! - **Windows:** the connection cost of the internet profile (`Fixed` or `Variable` cost,
//!   roaming, or over the data limit).
//! - **Linux:** NetworkManager's `GENERAL.METERED` of the primary interface (`nmcli`), when
//!   NetworkManager is there.
//!
//! `None` means unknown, which the scheduler treats as not metered.

#![cfg_attr(target_os = "macos", allow(unsafe_code))]

/// Whether the connection through `primary` (the default route's interface; only Linux needs
/// it) is metered.
pub fn read(primary: Option<&str>) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let _ = primary;
        macos::read()
    }
    #[cfg(windows)]
    {
        let _ = primary;
        windows_cost::read()
    }
    #[cfg(target_os = "linux")]
    {
        primary.and_then(linux::read)
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        let _ = primary;
        None
    }
}

/// `nmcli -g GENERAL.METERED` output: "yes", "yes (guessed)", "no", "no (guessed)", "unknown".
pub fn parse_nmcli_metered(output: &str) -> Option<bool> {
    let value = output.trim();
    if value.starts_with("yes") {
        Some(true)
    } else if value.starts_with("no") {
        Some(false)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::time::Duration;

    pub fn read(interface: &str) -> Option<bool> {
        if !crate::local::dhcp::valid_interface_name(interface) {
            return None;
        }
        let out = crate::process::run(
            "nmcli",
            &["-g", "GENERAL.METERED", "device", "show", interface],
            Duration::from_secs(2),
        )
        .ok()?;
        super::parse_nmcli_metered(&out)
    }
}

#[cfg(windows)]
mod windows_cost {
    use windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};

    pub fn read() -> Option<bool> {
        let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
        let cost = profile.GetConnectionCost().ok()?;
        let kind = cost.NetworkCostType().ok()?;
        let metered = kind == NetworkCostType::Fixed
            || kind == NetworkCostType::Variable
            || cost.Roaming().unwrap_or(false)
            || cost.OverDataLimit().unwrap_or(false);
        if kind == NetworkCostType::Unknown && !metered {
            None
        } else {
            Some(metered)
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::{Duration, Instant};

    use block2::{Block, RcBlock};
    use dispatch2::DispatchQueue;

    #[link(name = "Network", kind = "framework")]
    unsafe extern "C" {
        fn nw_path_monitor_create() -> *mut c_void;
        fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *const c_void);
        fn nw_path_monitor_set_update_handler(
            monitor: *mut c_void,
            handler: &Block<dyn Fn(*mut c_void)>,
        );
        fn nw_path_monitor_start(monitor: *mut c_void);
        fn nw_path_is_expensive(path: *mut c_void) -> bool;
        fn nw_path_is_constrained(path: *mut c_void) -> bool;
    }

    const UNKNOWN: u8 = 0;
    const NOT_METERED: u8 = 1;
    const METERED: u8 = 2;

    static STATE: AtomicU8 = AtomicU8::new(UNKNOWN);
    static STARTED: OnceLock<()> = OnceLock::new();

    fn start() {
        let queue = DispatchQueue::new("org.lagtrail.path-monitor", None);
        let handler = RcBlock::new(|path: *mut c_void| {
            // SAFETY: Network.framework passes a valid `nw_path_t` for the duration of the call.
            let metered = unsafe { nw_path_is_expensive(path) || nw_path_is_constrained(path) };
            STATE.store(
                if metered { METERED } else { NOT_METERED },
                Ordering::Relaxed,
            );
        });
        // SAFETY: the monitor is created here and never released (it lives for the process);
        // the queue is retained by the monitor once set, and the handler block is copied by
        // `nw_path_monitor_set_update_handler`. The queue's pointer is the `dispatch_queue_t`.
        unsafe {
            let monitor = nw_path_monitor_create();
            if monitor.is_null() {
                return;
            }
            nw_path_monitor_set_queue(monitor, (&*queue as *const DispatchQueue).cast());
            nw_path_monitor_set_update_handler(monitor, &handler);
            nw_path_monitor_start(monitor);
        }
        // The monitor holds its own references.
        std::mem::forget(queue);
    }

    pub fn read() -> Option<bool> {
        STARTED.get_or_init(start);
        // The first path arrives within milliseconds of the start.
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match STATE.load(Ordering::Relaxed) {
                METERED => return Some(true),
                NOT_METERED => return Some(false),
                _ if Instant::now() >= deadline => return None,
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nmcli_values() {
        assert_eq!(parse_nmcli_metered("yes\n"), Some(true));
        assert_eq!(parse_nmcli_metered("yes (guessed)"), Some(true));
        assert_eq!(parse_nmcli_metered("no (guessed)"), Some(false));
        assert_eq!(parse_nmcli_metered("unknown"), None);
    }

    /// Reads the real state; any answer is fine, it must not hang.
    #[test]
    fn reading_returns_quickly() {
        let start = std::time::Instant::now();
        let _ = read(None);
        let _ = read(None);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        #[cfg(target_os = "macos")]
        assert!(read(None).is_some(), "the path monitor answers on macOS");
    }
}
