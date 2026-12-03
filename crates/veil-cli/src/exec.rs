//! Running a child with delivered values, its output redacted by default.
//!
//! - Redaction off: the child inherits stdin, stdout, and stderr.
//! - Output to a pipe or file: stdout and stderr are relayed through a redactor each.
//! - Output to a terminal: the child runs on a pseudo-terminal, so colors and interactive
//!   programs keep working, and everything it prints is relayed through a redactor.

use std::{
    io::{IsTerminal as _, Read, Write},
    process::{Command, Stdio},
};

use anyhow::{Context, Result};

use crate::redact::Redactor;

#[derive(Debug, thiserror::Error)]
#[error("The child started, but Veil could not finish supervising it")]
pub struct Started;

fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

/// What to run.
pub struct Child<'a> {
    /// Program.
    pub program: &'a str,
    /// Its arguments.
    pub arguments: &'a [String],
    /// Environment variables to add.
    pub variables: &'a [(String, String)],
    /// Values to redact from its output; `None` turns redaction off.
    pub redact: Option<Vec<String>>,
}

/// Runs the child and returns its exit code.
pub fn run(child: &Child<'_>) -> Result<i32> {
    match &child.redact {
        None => inherit(child),
        Some(values) if std::io::stdout().is_terminal() => terminal(child, values),
        Some(values) => piped(child, values),
    }
}

/// How to run a child whose output goes back to a caller rather than to a stream.
pub struct Capture<'a> {
    /// Working directory; the current one when absent.
    pub dir: Option<&'a std::path::Path>,
    /// Bytes for its stdin; it reads end-of-file at once when absent.
    pub stdin: Option<&'a [u8]>,
    /// How long it may run before its process group is killed.
    pub timeout: std::time::Duration,
}

/// What a captured child left behind: its exit code and its redacted output.
pub struct Captured {
    /// Exit code, `128 + signal` when killed.
    pub code: i32,
    /// Whether it was killed for running past the timeout.
    pub timed_out: bool,
    /// Its stdout, redacted.
    pub stdout: Vec<u8>,
    /// Its stderr, redacted.
    pub stderr: Vec<u8>,
}

/// Runs the child in its own process group with its output captured and redacted. The group is
/// killed at the timeout, and once the child exits, so nothing it started keeps running with
/// the delivered values or holds the captured pipes open.
pub fn capture(child: &Child<'_>, how: &Capture<'_>) -> Result<Captured> {
    use std::os::unix::process::CommandExt as _;

    let mut command = command(child);
    command
        .stdin(if how.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(dir) = how.dir {
        command.current_dir(dir);
    }
    let mut process = command
        .spawn()
        .with_context(|| format!("cannot run {}", child.program))?;
    if let (Some(bytes), Some(mut pipe)) = (how.stdin, process.stdin.take()) {
        let bytes = bytes.to_vec();
        // A child that stops reading must not block the wait: write from a thread.
        std::thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        });
    }
    let stdout = drain(process.stdout.take());
    let stderr = drain(process.stderr.take());

    let deadline = std::time::Instant::now() + how.timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = process.try_wait().context(Started)? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            timed_out = true;
            kill_group(&process);
            break process.wait().context(Started)?;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    kill_group(&process);

    let values = child.redact.clone().unwrap_or_default();
    let collect = |reader: std::thread::JoinHandle<Vec<u8>>| {
        crate::redact::redact_all(&values, &reader.join().unwrap_or_default())
    };
    Ok(Captured {
        code: exit_code(status),
        timed_out,
        stdout: collect(stdout),
        stderr: collect(stderr),
    })
}

fn drain(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

fn kill_group(process: &std::process::Child) {
    let Ok(group) = i32::try_from(process.id()) else {
        return;
    };
    // The group may already be gone; there is nothing left to stop then.
    let _ = nix::sys::signal::killpg(
        nix::unistd::Pid::from_raw(group),
        nix::sys::signal::Signal::SIGKILL,
    );
}

fn command(child: &Child<'_>) -> Command {
    let mut command = Command::new(child.program);
    command.args(child.arguments);
    for (name, value) in child.variables {
        command.env(name, value);
    }
    command
}

fn inherit(child: &Child<'_>) -> Result<i32> {
    let mut process = command(child)
        .spawn()
        .with_context(|| format!("cannot run {}", child.program))?;
    let status = process.wait().context(Started)?;
    Ok(exit_code(status))
}

fn piped(child: &Child<'_>, values: &[String]) -> Result<i32> {
    let mut process = command(child)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {}", child.program))?;
    let stdout = process
        .stdout
        .take()
        .context("child stdout")
        .context(Started)?;
    let stderr = process
        .stderr
        .take()
        .context("child stderr")
        .context(Started)?;
    let out = relay(stdout, std::io::stdout(), Redactor::new(values));
    let err = relay(stderr, std::io::stderr(), Redactor::new(values));
    let status = process
        .wait()
        .context("cannot wait for the child")
        .context(Started)?;
    let _ = out.join();
    let _ = err.join();
    Ok(exit_code(status))
}

/// Copies `from` to `to` through `redactor` until end of file.
fn relay<R, W>(mut from: R, mut to: W, mut redactor: Redactor) -> std::thread::JoinHandle<()>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buffer = [0u8; 8192];
        loop {
            match from.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let _ = to.write_all(&redactor.feed(&buffer[..read]));
                    let _ = to.flush();
                }
            }
        }
        let _ = to.write_all(&redactor.finish());
        let _ = to.flush();
    })
}

fn terminal(child: &Child<'_>, values: &[String]) -> Result<i32> {
    use portable_pty::{CommandBuilder, PtySize, native_pty_system};

    let (cols, rows) = terminal_size::terminal_size()
        .map(|(width, height)| (width.0, height.0))
        .unwrap_or((80, 24));
    let pair = native_pty_system()
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .context("cannot open a pseudo-terminal")?;
    let mut builder = CommandBuilder::new(child.program);
    builder.args(child.arguments);
    builder.cwd(std::env::current_dir().context("cannot read the working directory")?);
    for (name, value) in child.variables {
        builder.env(name, value);
    }
    let mut process = pair
        .slave
        .spawn_command(builder)
        .with_context(|| format!("cannot run {}", child.program))?;
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .context("cannot read the pseudo-terminal")
        .context(Started)?;
    let mut writer = pair
        .master
        .take_writer()
        .context("cannot write the pseudo-terminal")
        .context(Started)?;
    let output = relay(reader, std::io::stdout(), Redactor::new(values));

    // Keystrokes go to the child unchanged; its own terminal settings decide what they mean.
    let raw = RawMode::enable();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        let mut stdin = std::io::stdin();
        while let Ok(read) = stdin.read(&mut buffer) {
            if read == 0 || writer.write_all(&buffer[..read]).is_err() {
                break;
            }
            let _ = writer.flush();
        }
    });

    let status = process
        .wait()
        .context("cannot wait for the child")
        .context(Started)?;
    drop(pair.master);
    let _ = output.join();
    drop(raw);
    Ok(status.exit_code() as i32)
}

/// Puts this process's terminal in raw mode while the child owns the screen.
struct RawMode(Option<nix::sys::termios::Termios>);

impl RawMode {
    fn enable() -> Self {
        use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            return Self(None);
        }
        let Ok(saved) = tcgetattr(&stdin) else {
            return Self(None);
        };
        let mut raw = saved.clone();
        cfmakeraw(&mut raw);
        if tcsetattr(&stdin, SetArg::TCSANOW, &raw).is_err() {
            return Self(None);
        }
        Self(Some(saved))
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if let Some(saved) = &self.0 {
            let _ = nix::sys::termios::tcsetattr(
                std::io::stdin(),
                nix::sys::termios::SetArg::TCSANOW,
                saved,
            );
        }
    }
}
