use crate::{
    logs::{LogBuffer, LogEntry},
    models::XrayStatus,
    transports::finalmask::{FinalMask, core_has_kind},
};
use chrono::{DateTime, Utc};
use std::{path::PathBuf, process::Stdio, sync::Arc, time::Duration};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, UpdateKind};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStderr, ChildStdout, Command},
    sync::RwLock,
};

/// The oldest xray the panel supports. Two things set it, and the later one
/// wins:
///
/// * the protobuf layout vendored under `backend/proto/` (v26.9.9, below);
/// * what the panel writes into configs. v26.11.9 renamed the freedom
///   `finalRules` block rule's `blockDelay` to `delay`, and an older core
///   ignores the new key without a word, so the operator's block delay
///   would simply stop applying. The same release added `hellochrome_155`,
///   which the fingerprint lists offer.
///
/// The protobuf half: the oldest xray whose layout matches the definitions vendored under
/// `backend/proto/`.
///
/// Two releases running have renumbered messages the panel fills in on every
/// inbound push. v26.9.8 moved `QuicParams` (a field inserted at 5 shifted
/// everything after it) and hysteria's `Config` (one inserted at 8 shifted the
/// masquerade fields). v26.9.9 moved `QuicParams` again, in the other
/// direction: `UdpHop udp_hop = 6` was deleted and all eleven fields above it
/// dropped one number.
///
/// That second move is why v26.9.8 is on the WRONG side of this floor rather
/// than the right one. The two layouts are incompatible in both directions and
/// the panel can only speak one of them.
///
/// The panel talks to the core in protobuf over gRPC, and that channel carries
/// no version handshake — a core on the other layout decodes the panel's bytes
/// with its own numbering and either refuses the message or, where the wire
/// types happen to line up, builds a different setting entirely. Neither end
/// says a word, so the panel says it instead.
pub const MIN_XRAY_VERSION: (u32, u32, u32) = (26, 11, 9);

/// `"v26.9.9"` → `(26, 9, 9)`. `None` for anything that is not three numbers,
/// which covers a custom build with its own version string.
fn parse_xray_version(tag: &str) -> Option<(u32, u32, u32)> {
    let mut parts = tag.trim().trim_start_matches('v').split('.');
    let major = parts.next()?.trim().parse().ok()?;
    let minor = parts.next()?.trim().parse().ok()?;
    let patch = parts.next()?.trim().parse().ok()?;
    Some((major, minor, patch))
}

/// Whether this core predates the vendored protobuf layout.
///
/// An unrecognisable version is NOT reported as too old: a hand-built core is
/// the operator's business, and a false alarm on every dashboard poll is worse
/// than staying quiet.
pub fn version_too_old(tag: &str) -> bool {
    parse_xray_version(tag).is_some_and(|v| v < MIN_XRAY_VERSION)
}

/// Whether this core has the mask. A version that is not three numbers is a
/// hand-built core and the operator's business, as in [`version_too_old`].
pub fn version_has_mask(tag: &str, kind: &str) -> bool {
    parse_xray_version(tag).is_none_or(|v| core_has_kind(v, kind))
}

/// `Err` with a message for the operator when this core would crash on the
/// mask — see [`core_has_kind`]. A mask that is not active is never sent.
fn check_mask_for(tag: &str, mask: &FinalMask) -> Result<(), String> {
    let kind = mask.kind();
    if !mask.is_active() || version_has_mask(tag, kind) {
        return Ok(());
    }
    let instead = match kind {
        "sudoku" => " ('tsudoku' replaced it)",
        "tsudoku" => " (it needs v26.12.31 or newer)",
        _ => "",
    };
    Err(format!(
        "xray {} has no '{kind}' FinalMask{instead} and would crash on it, so the panel does not send it",
        tag.trim(),
    ))
}

#[derive(Clone)]
pub struct XrayController {
    pub binary: PathBuf,
    pub config_path: PathBuf,
    state: Arc<RwLock<XrayState>>,
    /// Where xray's stdout/stderr lines are appended after parsing.
    logs: LogBuffer,
}

#[derive(Default)]
struct XrayState {
    /// Set only when this process spawned xray itself. None when we attached
    /// to an externally-managed PID (systemd, manual launch, prior panel run).
    child: Option<Child>,
    started_at: Option<DateTime<Utc>>,
    pid: Option<u32>,
    /// Last `xray version` output, together with the binary fingerprint it was
    /// read from. See [`XrayController::version`].
    version: Option<(BinaryStamp, String)>,
}

/// Size + mtime of the xray binary — enough to notice the installer swapping
/// it, and a `stat` instead of a process spawn.
type BinaryStamp = (u64, Option<std::time::SystemTime>);

impl XrayController {
    pub fn new(binary: PathBuf, config_path: PathBuf, logs: LogBuffer) -> Self {
        Self {
            binary,
            config_path,
            state: Arc::new(RwLock::new(XrayState::default())),
            logs,
        }
    }

    /// Attach to an already-running xray (matched by absolute binary path)
    /// or spawn one. Called on panel startup so a panel restart doesn't drop
    /// tunnels.
    pub async fn attach_or_start(&self) -> anyhow::Result<()> {
        if let Some(pid) = Self::detect_external_pid_for(&self.binary) {
            let mut state = self.state.write().await;
            state.pid = Some(pid);
            // We don't know the actual launch time of an external process; use
            // attach time as a best-effort hint for the dashboard.
            state.started_at = Some(Utc::now());
            drop(state);
            tracing::info!("attached to existing xray pid {pid}");
            crate::trust_store::note_core_adopted(process_env_var(pid, "SSL_CERT_FILE").as_deref());
            return Ok(());
        }
        self.start().await
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        let mut state = self.state.write().await;
        if state.child.is_some() || state.pid.is_some() {
            anyhow::bail!("xray already running");
        }
        let mut cmd = Command::new(&self.binary);
        cmd.arg("run")
            .arg("-config")
            .arg(&self.config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Intentional: panel restart should NOT kill xray. Drop just detaches.
            .kill_on_drop(false);
        // The roots from Settings › Root CAs, read by the core once, at start.
        let trust_tag = crate::trust_store::set_core_env(&mut cmd);
        let mut child = cmd.spawn()?;
        crate::trust_store::note_core_started(trust_tag);

        // Drain stdout/stderr line-by-line into the shared log buffer. The
        // tasks finish on their own when the pipes EOF (i.e. xray exits).
        if let Some(stdout) = child.stdout.take() {
            spawn_pipe_reader(stdout, self.logs.clone(), "info");
        }
        if let Some(stderr) = child.stderr.take() {
            // xray writes some non-error output to stderr too; the in-line
            // `[Warning]/[Error]` tag is what actually drives the level.
            spawn_pipe_reader(stderr, self.logs.clone(), "warn");
        }

        state.pid = child.id();
        state.child = Some(child);
        state.started_at = Some(Utc::now());
        // Format Option<u32> rather than substituting 0 for None — pid 0
        // would falsely point at the kernel idle/scheduler process in logs.
        let pid_repr = state.pid.map_or_else(|| "?".to_string(), |p| p.to_string());
        drop(state);

        // xray fails fast on bad config / port-already-in-use (its API
        // dokodemo on 127.0.0.1:62789 collides with any prior orphaned
        // instance that didn't get killed). Without this poll we'd cache a
        // PID that exited 50ms after spawn and the dashboard would lie
        // about xray being up. 800ms is enough to catch the early death
        // without making the happy-path noticeably slower.
        tokio::time::sleep(Duration::from_millis(800)).await;
        let exited_with = {
            let mut state = self.state.write().await;
            let exited = state
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten());
            if exited.is_some() {
                // Roll back the lifecycle fields so the next `start()` won't
                // bail with "already running" and so `status()` reports the
                // truth.
                state.child = None;
                state.pid = None;
                state.started_at = None;
            }
            exited
        };
        if let Some(status) = exited_with {
            anyhow::bail!(
                "xray exited immediately ({status}); check `/api/logs` for the xray output (typical cause: API port 62789 already in use by a stale xray instance)"
            );
        }

        tracing::info!(
            "xray started (pid {pid_repr}) with config {}",
            self.config_path.display()
        );
        Ok(())
    }

    pub async fn stop(&self) -> anyhow::Result<()> {
        // Take ALL the lifecycle fields up front, in a single critical
        // section. Earlier versions left `pid`/`started_at` in place during
        // graceful_kill to avoid a 3s "stopped" flicker on the dashboard,
        // but that opened a TOCTOU: a concurrent `start()` could spawn a new
        // process between our drop(state) and the post-kill cleanup, and
        // our cleanup would then overwrite the new pid with None. With a
        // single-admin UI the race is unlikely, but the cost of preventing
        // it (a brief "stopped" flicker while xray is actually shutting
        // down) is much smaller than the cost of a phantom-dead dashboard.
        let (child, pid) = {
            let mut state = self.state.write().await;
            let child = state.child.take();
            let pid = state.pid.take();
            state.started_at = None;
            drop(state);
            (child, pid)
        };

        if let Some(mut child) = child {
            // Owned process: send SIGTERM via sysinfo (so it flushes/closes
            // its sockets), wait for exit, then SIGKILL as a fallback. The
            // .wait() at the end reaps the zombie either way.
            if let Some(child_pid) = child.id() {
                Self::graceful_kill(child_pid).await;
            }
            let _ = child.wait().await;
            tracing::info!("xray stopped (owned child)");
        } else if let Some(pid) = pid {
            Self::kill_external_pid(pid).await?;
            tracing::info!("xray stopped (external pid {pid})");
        }

        Ok(())
    }

    pub async fn restart(&self) -> anyhow::Result<()> {
        // `stop` can fail if xray was already down or the kill timed out;
        // either way we still want to start a fresh process. Log the error
        // instead of swallowing it silently so the operator can correlate
        // a failing restart with the underlying stop problem.
        if let Err(e) = self.stop().await {
            tracing::warn!("xray stop during restart failed; starting anyway: {e}");
        }
        // Give the OS a beat to release the listening sockets.
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.start().await
    }

    pub async fn status(&self) -> XrayStatus {
        let state = self.state.read().await;
        let pid = state.pid;
        let started_at = state.started_at;
        drop(state);

        // For external attachments the Child is None — re-verify the process is
        // alive so the dashboard doesn't lie if xray crashed out from under us.
        let running = pid.is_some_and(Self::pid_alive);

        let version = self.version().await;
        XrayStatus {
            running,
            pid: if running { pid } else { None },
            proto_too_old: version.as_deref().is_some_and(version_too_old),
            version,
            started_at: started_at.map(|d| d.to_rfc3339()),
        }
    }

    /// The core's version string, read at most once per binary.
    ///
    /// `status()` is on `/api/dashboard/overview`, which every page polls every
    /// few seconds — spawning `xray version` each time is a process fork per
    /// poll, forever, for a string that only changes when the binary is
    /// replaced. Keyed by the file's size and mtime so an install or a manual
    /// swap invalidates it on its own, with no cache to remember to clear.
    pub async fn version(&self) -> Option<String> {
        let stamp = std::fs::metadata(&self.binary)
            .map(|m| (m.len(), m.modified().ok()))
            .ok()?;
        if let Some((cached, version)) = &self.state.read().await.version
            && *cached == stamp
        {
            return Some(version.clone());
        }
        let version = self.read_version().await.ok()?;
        self.state.write().await.version = Some((stamp, version.clone()));
        Some(version)
    }

    /// Must pass before a handler carrying `mask` goes to the core: it crashes
    /// on a mask it does not have instead of refusing it.
    pub async fn check_mask(&self, mask: &FinalMask) -> Result<(), String> {
        // Asked first so that the common case costs nothing.
        if !mask.is_active() {
            return Ok(());
        }
        self.version()
            .await
            .map_or(Ok(()), |tag| check_mask_for(&tag, mask))
    }

    pub async fn read_version(&self) -> anyhow::Result<String> {
        let output = Command::new(&self.binary).arg("version").output().await?;
        let text = String::from_utf8_lossy(&output.stdout);
        // First line looks like: "Xray 26.3.27 (Xray, Penetrates Everything.) ..."
        // The dashboard wants a tidy "v26.3.27".
        let first = text.lines().next().unwrap_or("").trim();
        let tag = first.split_whitespace().nth(1).unwrap_or(first);
        Ok(format!("v{tag}"))
    }

    /// Returns the PID of a running process whose executable path equals
    /// `binary` (after normalisation via `std::path::absolute`). The match is
    /// by absolute path, not filename — at boot we want to attach to *our* xray
    /// instance, not to some unrelated `xray.exe` that lives elsewhere on the
    /// host (e.g. v2rayN's bundled copy under `Downloads/v2rayN-...`).
    pub fn detect_external_pid_for(binary: &std::path::Path) -> Option<u32> {
        let target = std::path::absolute(binary).ok()?;
        let mut sys = process_table()?;
        // BOTH `with_cmd` and `with_exe` need to be enabled — without
        // `with_exe`, sysinfo doesn't query the executable path and
        // `Process::exe()` returns `None` for every process, making the
        // strict match below silently miss our xray every time.
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cmd(UpdateKind::Always)
                .with_exe(UpdateKind::Always),
        );
        sys.processes().iter().find_map(|(pid, p)| {
            // Prefer `exe()` (the kernel-reported binary path). If it's
            // None — usually a permissions issue on Windows when a process
            // was started by a different user — fall back to cmd[0],
            // which is the argv[0] the process was launched with.
            let exe_path = p.exe().map(std::path::PathBuf::from).or_else(|| {
                p.cmd()
                    .first()
                    .map(|s| std::path::PathBuf::from(s.to_string_lossy().into_owned()))
            })?;
            let exe_abs = std::path::absolute(&exe_path).ok()?;
            (exe_abs == target).then_some(pid.as_u32())
        })
    }

    fn pid_alive(pid: u32) -> bool {
        let Some(mut sys) = process_table() else {
            return false;
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[Pid::from_u32(pid)]),
            true,
            ProcessRefreshKind::nothing(),
        );
        sys.process(Pid::from_u32(pid)).is_some()
    }

    async fn kill_external_pid(pid: u32) -> anyhow::Result<()> {
        Self::graceful_kill(pid).await;
        if Self::pid_alive(pid) {
            anyhow::bail!("xray pid {pid} survived SIGTERM + SIGKILL");
        }
        Ok(())
    }

    /// Try to stop a process gracefully (SIGTERM on Unix), polling for exit
    /// up to ~3s, then fall back to SIGKILL. On Windows there's no portable
    /// SIGTERM equivalent — `TerminateProcess` is already roughly SIGKILL —
    /// so this collapses to a single forceful kill on that platform. Always
    /// completes (no error path): the caller verifies with `pid_alive`.
    // `async` is required for the Unix poll loop (tokio::time::sleep). On
    // Windows the `#[cfg(unix)]` block compiles out, leaving zero awaits —
    // clippy then sees an "unused async" we accept on purpose.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    async fn graceful_kill(pid: u32) {
        let pid_obj = Pid::from_u32(pid);
        // Single sysinfo::System for the whole operation. The process handle
        // returned by sys.process() borrows from `sys`, so on Unix where we
        // poll between SIGTERM and SIGKILL we have to re-refresh before the
        // fallback — but we don't have to build a new System.
        let Some(mut sys) = process_table() else {
            return;
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid_obj]),
            true,
            ProcessRefreshKind::nothing(),
        );

        #[cfg(unix)]
        if let Some(proc) = sys.process(pid_obj)
            && proc.kill_with(sysinfo::Signal::Term) == Some(true)
        {
            // xray on a clean shutdown returns within sub-second; cap
            // the wait at 3s so a hung process doesn't stall stop().
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if !Self::pid_alive(pid) {
                    return;
                }
            }
            // SIGTERM didn't take — re-refresh so the SIGKILL fallback below
            // sees the current process state (or `None` if it just exited).
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid_obj]),
                true,
                ProcessRefreshKind::nothing(),
            );
        }

        // SIGKILL fallback (always taken on Windows, taken on Unix only if
        // SIGTERM didn't land or the process refused to exit within the
        // grace window).
        if let Some(proc) = sys.process(pid_obj) {
            proc.kill();
        }
    }
}

/// One variable from a running process's environment, if the OS lets the
/// panel read it (same user, or root — the panel is either).
fn process_env_var(pid: u32, name: &str) -> Option<String> {
    let mut sys = process_table()?;
    let pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_environ(UpdateKind::Always),
    );
    let prefix = format!("{name}=");
    sys.process(pid)?
        .environ()
        .iter()
        .find_map(|kv| kv.to_str()?.strip_prefix(&prefix).map(str::to_owned))
}

/// sysinfo's process table, or `None` on a platform it has no backend for
/// (its constructors are fallible since 0.40). Never `None` on the Linux and
/// Windows hosts the panel runs on; where it is, the process lookups below
/// find nothing rather than failing.
fn process_table() -> Option<System> {
    System::new_with_specifics(RefreshKind::nothing())
        .inspect_err(|e| tracing::warn!("sysinfo process table unavailable: {e}"))
        .ok()
}

/// Trait so `spawn_pipe_reader` can take either stdout or stderr.
trait AsyncReadSend: tokio::io::AsyncRead + Send + Unpin + 'static {}
impl AsyncReadSend for ChildStdout {}
impl AsyncReadSend for ChildStderr {}

/// Drain a process pipe into the panel's log buffer, one entry per line.
/// `fallback_level` is used when xray prints a line without a recognizable
/// `[Info]/[Warning]/[Error]` tag (stdout defaults to info, stderr to warn).
fn spawn_pipe_reader<R: AsyncReadSend>(pipe: R, logs: LogBuffer, fallback_level: &'static str) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(pipe).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.is_empty() {
                continue;
            }
            logs.push(parse_xray_line(&line, fallback_level));
        }
    });
}

/// Convert one xray output line into a `LogEntry`. xray prints lines like:
///
/// ```text
/// 2026/05/15 07:52:55 [Warning] core: Xray 26.4.25 started            (system)
/// 2026/05/15 07:52:55.123456 from 1.2.3.4:5 accepted tcp:x [in >> out] (access)
/// ```
///
/// Both carry xray's own timestamp; we strip it unconditionally — our
/// `LogEntry.timestamp` is the authoritative one — so the UI never shows two
/// (often differently-zoned) clocks per line. The level comes from a leading
/// `[Level]` tag when present (system lines); access lines have no level tag —
/// their first `[` is a routing tag (`[inbound >> outbound]`) mid-line, which
/// must NOT be read as a level — so they fall back to the pipe default.
fn parse_xray_line(line: &str, fallback_level: &str) -> LogEntry {
    let body = strip_xray_timestamp(line);
    let mut level = fallback_level.to_string();
    let mut message = body.to_string();

    if let Some(rest) = body.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let normalized = match rest[..end].to_ascii_lowercase().as_str() {
            "warning" | "warn" => Some("warn"),
            "info" => Some("info"),
            "error" => Some("error"),
            "debug" => Some("debug"),
            _ => None,
        };
        if let Some(lvl) = normalized {
            level = lvl.to_string();
            message = rest[end + 1..].trim().to_string();
        }
    }

    LogEntry {
        timestamp: Utc::now().to_rfc3339(),
        level,
        target: "xray".to_string(),
        message,
    }
}

/// Strip xray's leading `2006/01/02 15:04:05[.000000] ` timestamp, returning
/// the remainder. Xray stamps every line in its own process timezone while the
/// panel re-stamps each entry in UTC, so keeping xray's would show two clashing
/// clocks per line. Lines that don't start with that fixed shape (e.g. the
/// startup banner) pass through unchanged.
fn strip_xray_timestamp(line: &str) -> &str {
    let b = line.as_bytes();
    // Cheap byte-shape check for "YYYY/MM/DD HH:MM:SS" — avoids a regex dep.
    let looks_like_ts = b.len() > 19
        && b[0].is_ascii_digit()
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':';
    if !looks_like_ts {
        return line;
    }
    // After "HH:MM:SS" (offset 19) comes either " " or ".<micros> "; the first
    // space ends the timestamp token.
    line[19..]
        .find(' ')
        .map_or(line, |sp| line[19 + sp + 1..].trim_start())
}

#[cfg(test)]
mod tests {
    use super::{
        check_mask_for, parse_xray_line, strip_xray_timestamp, version_has_mask, version_too_old,
    };
    use crate::transports::finalmask::{FinalMask, SudokuParams, TsudokuParams};

    /// The comparison is on numbers, not on the string: "26.11.9" is newer than
    /// "26.9.9" and sorts before it alphabetically.
    ///
    /// v26.9.8 is on the flagged side for the protobuf layout (v26.9.9
    /// renumbered `QuicParams` a second time); everything before v26.11.9 for
    /// the config keys the panel writes.
    #[test]
    fn a_core_older_than_the_panel_supports_is_flagged() {
        for old in [
            "v26.10.31",
            "v26.10.1",
            "v26.9.9",
            "v26.9.8",
            "v26.7.11",
            "v26.7.28",
            "v26.3.27",
            "v25.12.31",
            "26.9.7",
        ] {
            assert!(version_too_old(old), "{old} should be flagged");
        }
        for ok in [
            "v26.11.9",
            "v26.11.10",
            "v26.12.1",
            "v27.0.0",
            "  v26.11.9  ",
        ] {
            assert!(!version_too_old(ok), "{ok} should pass");
        }
    }

    /// A core that does not report three numbers is left alone rather than
    /// warned about on every dashboard poll.
    #[test]
    fn an_unrecognisable_version_is_not_flagged() {
        for odd in ["", "v", "custom", "v26", "v26.9", "vX.Y.Z", "26.9.8-dev"] {
            assert!(!version_too_old(odd), "{odd} should not be flagged");
        }
    }

    /// The core does not refuse a mask it does not have, it dies on it, and it
    /// does so in both directions across v26.12.31.
    #[test]
    fn a_mask_the_core_does_not_have_is_held_back() {
        let sudoku = FinalMask::Sudoku(SudokuParams {
            password: "pw".to_owned(),
            ..SudokuParams::default()
        });
        let tsudoku = FinalMask::Tsudoku(TsudokuParams {
            password: "069a79f4-44e9-4726-a5be-fca90e38aaf5".to_owned(),
            ..TsudokuParams::default()
        });
        for old in ["v26.11.9", "v26.12.22", "v26.12.30"] {
            assert!(check_mask_for(old, &sudoku).is_ok(), "{old} has sudoku");
            assert!(
                check_mask_for(old, &tsudoku).is_err(),
                "{old} has no tsudoku"
            );
        }
        for new in ["v26.12.31", "v27.1.1"] {
            assert!(check_mask_for(new, &sudoku).is_err(), "{new} has no sudoku");
            assert!(check_mask_for(new, &tsudoku).is_ok(), "{new} has tsudoku");
        }
        // The rest did not change hands.
        for kind in ["none", "fragment", "noise", "salamander", "xmc", "xicmp"] {
            assert!(version_has_mask("v26.11.9", kind) && version_has_mask("v26.12.31", kind));
        }
        // Without a password the mask is never built, so there is nothing to
        // hold back; and a hand-built core is not second-guessed.
        let blank = FinalMask::Sudoku(SudokuParams::default());
        assert!(check_mask_for("v26.12.31", &blank).is_ok());
        assert!(check_mask_for("custom", &sudoku).is_ok());
    }

    #[test]
    fn strips_access_line_timestamp_and_keeps_routing_tag() {
        // Access lines have no [Level] tag; the [in >> out] routing tag must not
        // be read as a level, and xray's own timestamp must be dropped.
        let line = "2026/07/11 21:18:31.470041 from 1.2.3.4:44232 accepted udp:8.8.8.8:443 [JP-XHTTP >> direct] email: u";
        let e = parse_xray_line(line, "info");
        assert_eq!(e.level, "info");
        assert_eq!(
            e.message,
            "from 1.2.3.4:44232 accepted udp:8.8.8.8:443 [JP-XHTTP >> direct] email: u"
        );
        assert!(
            !e.message.contains("2026/07/11"),
            "xray timestamp not stripped"
        );
    }

    #[test]
    fn parses_system_line_level_and_strips_timestamp() {
        let line = "2026/07/11 21:14:12 [Warning] core: Xray 26.7.11 started";
        let e = parse_xray_line(line, "info");
        assert_eq!(e.level, "warn");
        assert_eq!(e.message, "core: Xray 26.7.11 started");
    }

    #[test]
    fn error_message_with_inner_bracket_survives() {
        let line = "2026/07/11 21:15:08 [Error] transport/internet/splithttp: accept tcp [::]:443: use of closed network connection";
        let e = parse_xray_line(line, "info");
        assert_eq!(e.level, "error");
        assert_eq!(
            e.message,
            "transport/internet/splithttp: accept tcp [::]:443: use of closed network connection"
        );
    }

    #[test]
    fn line_without_timestamp_passes_through() {
        assert_eq!(
            strip_xray_timestamp("A unified platform for anti-censorship."),
            "A unified platform for anti-censorship."
        );
        let e = parse_xray_line("A unified platform for anti-censorship.", "info");
        assert_eq!(e.message, "A unified platform for anti-censorship.");
    }
}
