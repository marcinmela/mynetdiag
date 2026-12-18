//! Running a system tool with a hard time limit (DESIGN §5.3: nothing may wait forever).

use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Time limit for the read-only system tools used by [`crate::local`] (`scutil`).
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs `program` with `args` and returns its standard output. A non-zero exit status is an
/// error; [`output`] returns it instead.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> io::Result<String> {
    let (status, out) = output(program, args, timeout)?;
    if !status.success() {
        return Err(io::Error::other(format!("{program} exited with {status}")));
    }
    Ok(out)
}

/// Runs `program` with `args` and returns its exit status and standard output.
///
/// Standard output is read on a separate thread, so a large output cannot fill the pipe and
/// block the child. After `timeout` the child is killed and the result is `TimedOut`. The reader
/// is never joined: a descendant that inherited the pipe could keep it open past the deadline, so
/// its result arrives through a channel with the remaining time, and on a timeout the thread is
/// left to finish on its own when the pipe closes.
pub fn output(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> io::Result<(std::process::ExitStatus, String)> {
    let started = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = tx.send(stdout.read_to_end(&mut out).map(|_| out));
    });
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{program} did not finish within {} ms", timeout.as_millis()),
        )
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timed_out());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let remaining = timeout.saturating_sub(started.elapsed());
    let out = match rx.recv_timeout(remaining) {
        Ok(result) => result?,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(timed_out()),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(io::Error::other("output reader failed"));
        }
    };
    Ok((status, String::from_utf8_lossy(&out).into_owned()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn returns_output() {
        let out = run("/bin/sh", &["-c", "echo hello"], TOOL_TIMEOUT).unwrap();
        assert_eq!(out, "hello\n");
    }

    #[test]
    fn large_output_does_not_block() {
        // More than a pipe buffer (64 KiB on macOS and Linux).
        let out = run(
            "/bin/sh",
            &[
                "-c",
                "i=0; while [ $i -lt 20000 ]; do echo 0123456789; i=$((i+1)); done",
            ],
            Duration::from_secs(20),
        )
        .unwrap();
        assert_eq!(out.len(), 20000 * 11);
    }

    #[test]
    fn times_out_and_kills() {
        let started = Instant::now();
        let err = run(
            "/bin/sh",
            &["-c", "exec sleep 5"],
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_descendant_holding_the_pipe_does_not_block() {
        // The shell is killed at the deadline, but its `sleep` child keeps the pipe open.
        let started = Instant::now();
        let err = run(
            "/bin/sh",
            &["-c", "sleep 5; echo done"],
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        // The tool exits at once but leaves a background child holding the pipe.
        let started = Instant::now();
        let err = run(
            "/bin/sh",
            &["-c", "sleep 5 & echo hi"],
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn failure_is_an_error() {
        assert!(run("/bin/sh", &["-c", "exit 3"], TOOL_TIMEOUT).is_err());
        let (status, out) = output("/bin/sh", &["-c", "echo x; exit 3"], TOOL_TIMEOUT).unwrap();
        assert_eq!((status.code(), out.as_str()), (Some(3), "x\n"));
        assert!(run("/nonexistent/tool", &[], TOOL_TIMEOUT).is_err());
    }
}
