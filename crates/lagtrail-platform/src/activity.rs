//! Keeping macOS App Nap away while measuring (DESIGN §5.3, ADR 006 decision 4).
//!
//! While an [`Activity`] is alive, the process holds `NSProcessInfo beginActivityWithOptions:`
//! with `NSActivityUserInitiatedAllowingIdleSystemSleep`: App Nap and timer coalescing do not
//! apply, but the Mac may still go to idle sleep (sleep is a gap in the data, not something to
//! prevent). Dropping the guard ends the activity. S15 holds one while at least one monitor is
//! enabled. `latency_critical` adds `NSActivityLatencyCritical`; ADR 006 decides whether to use it
//! after the battery run.
//!
//! On Windows and Linux the guard does nothing. Windows power throttling is handled in S23.

#![cfg_attr(target_os = "macos", allow(unsafe_code))]

/// A held activity. Not `Send`: begin and end it on the same thread (the token is an
/// Objective-C object).
pub struct Activity {
    #[cfg(target_os = "macos")]
    token:
        objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>,
    #[cfg(not(target_os = "macos"))]
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Activity {
    /// Begins an activity. `reason` is for the system's diagnostics, not shown to the user.
    pub fn begin(reason: &str, latency_critical: bool) -> Activity {
        #[cfg(target_os = "macos")]
        {
            use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};
            let mut options = NSActivityOptions::UserInitiatedAllowingIdleSystemSleep;
            if latency_critical {
                options |= NSActivityOptions::LatencyCritical;
            }
            let reason = NSString::from_str(reason);
            let token =
                NSProcessInfo::processInfo().beginActivityWithOptions_reason(options, &reason);
            Activity { token }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (reason, latency_critical);
            Activity {
                _not_send: std::marker::PhantomData,
            }
        }
    }

    /// Whether this OS actually holds something (macOS only).
    pub fn is_effective(&self) -> bool {
        cfg!(target_os = "macos")
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: `token` is the object `beginActivityWithOptions:reason:` returned, and it
            // is ended exactly once, here.
            unsafe { objc2_foundation::NSProcessInfo::processInfo().endActivity(&self.token) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_and_end() {
        let a = Activity::begin("Lagtrail test", false);
        assert_eq!(a.is_effective(), cfg!(target_os = "macos"));
        drop(a);
        // Nested and repeated activities are allowed.
        let outer = Activity::begin("Lagtrail test outer", true);
        let inner = Activity::begin("Lagtrail test inner", false);
        drop(inner);
        drop(outer);
    }
}
