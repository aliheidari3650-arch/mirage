use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

/// Maximum time a single lifecycle hook may run before it is killed.
const HOOK_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of bytes retained from each of a hook's stdout/stderr streams.
/// Extra bytes are discarded, but the streams keep being drained so the child
/// never blocks on a full pipe.
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// How often to poll a running hook's status.
const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Total grace period for collecting output from both streams after the child
/// is reaped. A background grandchild may keep a pipe open indefinitely, so
/// this wait must be bounded.
const OUTPUT_GRACE: Duration = Duration::from_secs(1);

/// Validate a TUN interface name before interpolating it into a shell command.
///
/// The value is substituted into an `sh -c` command, so it must not be able to
/// introduce shell metacharacters or path traversal. This mirrors Linux's
/// interface-name rules (<= 15 chars, no whitespace or `:`/`/`).
fn validate_interface_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 || name == "." || name == ".." {
        return false;
    }
    if name.starts_with('-') {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Manages lifecycle hooks (PostUp / PostDown scripts).
///
/// Executes user-defined shell commands after the tunnel interface is created
/// (PostUp) and before it is destroyed (PostDown). This follows the same
/// pattern as WireGuard's PostUp/PostDown configuration.
///
/// The `%i` placeholder in commands is replaced with the actual TUN interface
/// name (e.g. "turbo0"). If the interface name is invalid, no hooks are run at
/// all (fail closed) for the lifetime of this object.
pub struct LifecycleHooks {
    interface_name: String,
    post_down: Vec<String>,
    hooks_enabled: bool,
}

impl LifecycleHooks {
    /// Create hooks and immediately execute PostUp commands.
    pub fn run_post_up(interface_name: String, post_up: &[String], post_down: Vec<String>) -> Self {
        if !validate_interface_name(&interface_name) {
            error!(
                "Refusing to run lifecycle hooks for invalid interface name {:?}",
                interface_name
            );
            // Fail closed: neither PostUp nor the eventual PostDown may run.
            return Self {
                interface_name,
                post_down,
                hooks_enabled: false,
            };
        }

        if !post_up.is_empty() {
            info!(
                "Running {} PostUp command(s) for interface {}",
                post_up.len(),
                interface_name
            );
            for cmd in post_up {
                // Fail open: a failing command is logged and we continue.
                run_hook(&interface_name, cmd);
            }
        }

        Self {
            interface_name,
            post_down,
            hooks_enabled: true,
        }
    }
}

impl Drop for LifecycleHooks {
    fn drop(&mut self) {
        if !self.hooks_enabled || !validate_interface_name(&self.interface_name) {
            return;
        }
        if !self.post_down.is_empty() {
            info!(
                "Running {} PostDown command(s) for interface {}",
                self.post_down.len(),
                self.interface_name
            );
            for cmd in &self.post_down {
                // Fail open: a failing command is logged and we continue.
                run_hook(&self.interface_name, cmd);
            }
        }
    }
}

/// Execute a single hook command with the default timeout and output grace.
fn run_hook(interface_name: &str, cmd: &str) {
    run_hook_with_timeout(interface_name, cmd, HOOK_TIMEOUT, OUTPUT_GRACE);
}

/// Execute a single hook command, replacing `%i` with the interface name.
///
/// The command is spawned with piped stdout/stderr and bounded output capture.
/// If it does not exit within `timeout` it is killed and reaped, and a warning
/// is logged. Output collection is bounded by `grace` so a grandchild holding a
/// pipe open cannot hang the caller. Failures never propagate to the caller.
fn run_hook_with_timeout(interface_name: &str, cmd: &str, timeout: Duration, grace: Duration) {
    // Defensive check even though callers validate up front: a hook must never
    // receive an unsanitized interface name.
    if !validate_interface_name(interface_name) {
        error!(
            "Refusing to run hook for invalid interface name {:?}",
            interface_name
        );
        return;
    }

    let expanded = cmd.replace("%i", interface_name);
    debug!("Executing hook: {}", expanded);

    #[cfg(unix)]
    let shell = "/bin/sh";
    #[cfg(not(unix))]
    let shell = "sh";
    let mut command = Command::new(shell);
    command
        .args(["-c", &expanded])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Put the hook in its own process group so a timeout can kill the whole
    // tree (a shell may spawn grandchildren that inherit the output pipes).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            warn!("Failed to execute hook: {} — {}", expanded, e);
            return;
        }
    };

    // Drain both pipes on separate threads so a hook that writes a lot cannot
    // block on a full pipe. Each thread keeps at most MAX_OUTPUT_BYTES and sends
    // the result over a channel. The handles are intentionally discarded: if we
    // run out of grace, the thread is left detached (still capped, still
    // draining) and exits on its own when the pipe finally closes.
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(reader) = child.stdout.take() {
        let _ = spawn_output_reader(reader, stdout_tx);
    }
    if let Some(reader) = child.stderr.take() {
        let _ = spawn_output_reader(reader, stderr_tx);
    }

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_hook(&mut child);
                    let _ = child.wait();
                    warn!(
                        "Hook command timed out after {:?}: {}",
                        start.elapsed(),
                        expanded
                    );
                    break None;
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                kill_hook(&mut child);
                let _ = child.wait();
                warn!("Failed while waiting for hook {}: {}", expanded, e);
                break None;
            }
        }
    };

    // The child is reaped. Wait only for a bounded total grace to collect the
    // readers' capped bytes; a grandchild that inherited the pipes (including
    // one that escaped the process group) must not block us indefinitely.
    let deadline = Instant::now() + grace;
    let stdout = collect_output(stdout_rx, deadline, "stdout", &expanded);
    let stderr = collect_output(stderr_rx, deadline, "stderr", &expanded);

    match status {
        Some(status) if status.success() => {
            let stdout = String::from_utf8_lossy(&stdout);
            if !stdout.trim().is_empty() {
                debug!("Hook output: {}", stdout.trim());
            }
        }
        Some(status) => {
            let stderr = String::from_utf8_lossy(&stderr);
            warn!(
                "Hook command failed ({}): {} — {}",
                status,
                expanded,
                stderr.trim()
            );
        }
        // Timed out or could not be waited on; already logged above.
        None => {}
    }
}

/// Kill a timed-out hook and any processes it spawned, so that inherited output
/// pipes are closed and the reader threads can finish.
fn kill_hook(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // The child was started as a process-group leader, so a negative pid
        // signals the entire group (including grandchildren).
        // Guard against pid <= 1 or > i32::MAX so we never pass 0 or -1 to kill().
        let pid = child.id();
        if pid > 1 && pid <= i32::MAX as u32 {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        } else {
            let _ = child.kill();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
}

/// Collect one stream's output, waiting at most until the shared `deadline`.
/// On expiry the warning is logged, the output is dropped, and the reader
/// thread is left detached (never joined) so it cannot hang the caller.
fn collect_output(
    rx: mpsc::Receiver<Vec<u8>>,
    deadline: Instant,
    stream: &str,
    expanded: &str,
) -> Vec<u8> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            warn!(
                "Timed out collecting {} output from hook {}; proceeding without it",
                stream, expanded
            );
            Vec::new()
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            warn!(
                "Output reader for {} disconnected on hook {}; proceeding without it",
                stream, expanded
            );
            Vec::new()
        }
    }
}

/// Read `reader` to EOF, retaining at most MAX_OUTPUT_BYTES and discarding the
/// rest, then send the retained bytes over `sender`. The caller never joins
/// this thread: it is bounded in memory and exits when the pipe closes.
fn spawn_output_reader<R: Read + Send + 'static>(
    mut reader: R,
    sender: mpsc::Sender<Vec<u8>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut kept = Vec::with_capacity(MAX_OUTPUT_BYTES.min(8192));
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
                    if remaining > 0 {
                        kept.extend_from_slice(&buf[..n.min(remaining)]);
                    }
                    // Any bytes beyond the cap are intentionally discarded.
                }
                Err(_) => break,
            }
        }
        // If the receiver was dropped on grace expiry this simply returns Err;
        // the thread still exits normally.
        let _ = sender.send(kept);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_interface_names() {
        for name in ["turbo0", "tun-1", "wg.0"] {
            assert!(validate_interface_name(name), "{:?} should be valid", name);
        }
    }

    #[test]
    fn rejects_invalid_interface_names() {
        let invalid = [
            "",
            "-rf",
            "a b",
            "tun0;id",
            "tun0|id",
            "`id`",
            "$(id)",
            "tun0&&id",
            "../evil",
            "a/b",
            "tun0\nid",
            "abcdefghijklmnop", // 16 chars
            "tun0:x",
            "tun0*",
            ".",
            "..",
        ];
        for name in invalid {
            assert!(
                !validate_interface_name(name),
                "{:?} should be invalid",
                name
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn invalid_interface_name_runs_no_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let up_marker = dir.path().join("post_up_ran");
        let down_marker = dir.path().join("post_down_ran");

        let post_up = vec![format!("touch '{}'", up_marker.display())];
        let post_down = vec![format!("touch '{}'", down_marker.display())];

        let hooks = LifecycleHooks::run_post_up("-invalid".to_string(), &post_up, post_down);
        assert!(
            !up_marker.exists(),
            "PostUp must not run for an invalid name"
        );
        drop(hooks);
        assert!(
            !down_marker.exists(),
            "PostDown must not run for an invalid name"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hook_timeout_returns_quickly() {
        let start = Instant::now();
        run_hook_with_timeout(
            "turbo0",
            "sleep 30",
            Duration::from_millis(300),
            Duration::from_millis(200),
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "hook should be killed promptly on timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn huge_output_completes_without_hanging() {
        let start = Instant::now();
        run_hook_with_timeout(
            "turbo0",
            "yes abcdefghij | head -c 200000",
            Duration::from_secs(5),
            Duration::from_secs(2),
        );
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "hook producing large output should drain and finish"
        );
    }

    #[cfg(unix)]
    #[test]
    fn background_grandchild_does_not_hang_collection() {
        // The shell exits successfully at once, but the backgrounded `sleep`
        // inherits the output pipes and keeps them open. Collection must be
        // bounded by the grace period, and the process group must NOT be killed
        // on this normal-exit path (daemons started by PostUp may be intentional).
        let start = Instant::now();
        run_hook_with_timeout(
            "turbo0",
            "sleep 30 &",
            Duration::from_millis(300),
            Duration::from_millis(200),
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "background grandchild holding the pipes must not block the hook"
        );
    }
}
