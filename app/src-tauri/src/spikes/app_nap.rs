//! SPIKE (S04, risk R5): keeping macOS App Nap away from the measuring process.
//!
//! `NSProcessInfo beginActivityWithOptions:reason:` with
//! `NSActivityUserInitiatedAllowingIdleSystemSleep` tells the system that the process does
//! user-requested work: App Nap and timer coalescing do not apply, but the Mac may still go
//! to idle sleep (a sleeping computer is a gap in the data, DESIGN §5.3, not something we
//! want to prevent). Optionally `NSActivityLatencyCritical` asks for precise timers too.

/// Which activity options to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    /// Nothing: the system may nap the process (the control run).
    None,
    /// `NSActivityUserInitiatedAllowingIdleSystemSleep`.
    UserInitiated,
    /// `UserInitiated` plus `NSActivityLatencyCritical`.
    LatencyCritical,
}

impl Activity {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "allow" => Ok(Self::None),
            "prevent" => Ok(Self::UserInitiated),
            "prevent-latency" => Ok(Self::LatencyCritical),
            other => Err(format!(
                "--app-nap: expected allow, prevent or prevent-latency, got {other:?}"
            )),
        }
    }

    /// Value used in file names and metadata.
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "allow",
            Self::UserInitiated => "prevent",
            Self::LatencyCritical => "prevent-latency",
        }
    }
}

/// Starts the activity for the rest of the process lifetime. Returns whether an activity is
/// held (always `false` outside macOS or for [`Activity::None`]).
#[cfg(target_os = "macos")]
pub fn hold(activity: Activity) -> bool {
    use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};

    let options = match activity {
        Activity::None => return false,
        Activity::UserInitiated => NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
        Activity::LatencyCritical => {
            NSActivityOptions::UserInitiatedAllowingIdleSystemSleep
                | NSActivityOptions::LatencyCritical
        }
    };
    let reason = NSString::from_str("Lagtrail timer spike: periodic network measurements");
    let token = NSProcessInfo::processInfo().beginActivityWithOptions_reason(options, &reason);
    // Ending the activity needs an unsafe call; the harness holds it until the process exits.
    std::mem::forget(token);
    true
}

#[cfg(not(target_os = "macos"))]
pub fn hold(_activity: Activity) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_label_round_trip() {
        for value in ["allow", "prevent", "prevent-latency"] {
            assert_eq!(Activity::parse(value).unwrap().label(), value);
        }
        assert!(Activity::parse("off").is_err());
        assert!(!hold(Activity::None));
    }
}
