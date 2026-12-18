//! System notifications (S17, ADR 022): alerts of continuous monitoring.
//!
//! On macOS through `UNUserNotificationCenter`. The first notification asks the user for
//! permission (macOS shows its own prompt once); a refusal is [`NotifyError::Denied`]. A delegate
//! asks for banners also while the app is in front, which macOS otherwise suppresses.
//!
//! _Why not `tauri-plugin-notification`:_ on macOS it uses the deprecated `NSUserNotification`
//! (through `mac-notification-sys`) and ignores its result. On macOS 27 nothing was shown and the
//! app never appeared in the notification settings (ADR 022).
//!
//! Windows and Linux return [`NotifyError::Unsupported`]; the app uses the plugin there.

#![cfg_attr(target_os = "macos", allow(unsafe_code))]

/// Why a notification was not posted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyError {
    /// Not implemented on this OS (the caller has another way).
    Unsupported,
    /// The user turned notifications off for the app (or refused the prompt).
    Denied,
    /// The system refused or did not answer in time.
    Failed(String),
}

/// Posts a notification and waits until the system took it (at most `wait`). The first call may
/// show the system's permission prompt and waits for the answer: call it off the main thread and
/// off threads that must not stall.
pub fn post(
    id: &str,
    title: &str,
    body: &str,
    wait: std::time::Duration,
) -> Result<(), NotifyError> {
    #[cfg(target_os = "macos")]
    {
        macos::post(id, title, body, wait)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (id, title, body, wait);
        Err(NotifyError::Unsupported)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::sync::Once;
    use std::sync::mpsc;
    use std::time::Duration;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{AllocAnyThread, define_class, msg_send};
    use objc2_foundation::{NSError, NSString};
    use objc2_user_notifications::{
        UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
        UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationSound,
        UNUserNotificationCenter, UNUserNotificationCenterDelegate,
    };

    use super::NotifyError;

    define_class!(
        // SAFETY: NSObject has no subclassing requirements; the class has no ivars.
        #[unsafe(super(NSObject))]
        #[name = "LagtrailNotificationDelegate"]
        struct Delegate;

        unsafe impl NSObjectProtocol for Delegate {}

        unsafe impl UNUserNotificationCenterDelegate for Delegate {
            /// Show alerts as banners also while the app is in front.
            #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
            fn will_present(
                &self,
                _center: &UNUserNotificationCenter,
                _notification: &UNNotification,
                handler: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
            ) {
                handler.call((UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List
                    | UNNotificationPresentationOptions::Sound,));
            }
        }
    );

    impl Delegate {
        fn new() -> Retained<Self> {
            let this = Self::alloc().set_ivars(());
            // SAFETY: `init` of NSObject on a freshly allocated instance.
            unsafe { msg_send![super(this), init] }
        }
    }

    static DELEGATE: Once = Once::new();

    fn error_text(error: *mut NSError) -> Option<String> {
        // SAFETY: the system passes a valid error or null to the completion handlers.
        unsafe { error.as_ref() }.map(|e| e.localizedDescription().to_string())
    }

    pub fn post(id: &str, title: &str, body: &str, wait: Duration) -> Result<(), NotifyError> {
        let center = UNUserNotificationCenter::currentNotificationCenter();
        DELEGATE.call_once(|| {
            let delegate = Delegate::new();
            center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
            // The center keeps a weak reference: the delegate lives as long as the app.
            std::mem::forget(delegate);
        });

        let (tx, rx) = mpsc::channel::<Result<bool, String>>();
        let handler = RcBlock::new(move |granted: Bool, error: *mut NSError| {
            let _ = tx.send(match error_text(error) {
                Some(e) if !granted.as_bool() => Err(e),
                _ => Ok(granted.as_bool()),
            });
        });
        center.requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
            &handler,
        );
        match rx.recv_timeout(wait) {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Err(NotifyError::Denied),
            Ok(Err(e)) => return Err(NotifyError::Failed(e)),
            Err(_) => {
                return Err(NotifyError::Failed(
                    "no answer to the permission request".into(),
                ));
            }
        }

        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(title));
        content.setBody(&NSString::from_str(body));
        content.setSound(Some(&UNNotificationSound::defaultSound()));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(id),
            &content,
            None,
        );
        let (tx, rx) = mpsc::channel::<Option<String>>();
        let done = RcBlock::new(move |error: *mut NSError| {
            let _ = tx.send(error_text(error));
        });
        center.addNotificationRequest_withCompletionHandler(&request, Some(&done));
        match rx.recv_timeout(wait) {
            Ok(None) => Ok(()),
            Ok(Some(e)) => Err(NotifyError::Failed(e)),
            Err(_) => Err(NotifyError::Failed("the notification was not taken".into())),
        }
    }
}
