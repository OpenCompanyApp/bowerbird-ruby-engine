//! Owns one guest and its deadline. Host effects are not owned by this process;
//! termination cannot roll back or prove non-delivery of a dispatched mutation.
use crate::{
    cli::failure,
    isolation,
    protocol::{Request, PROTOCOL},
    transport::{self, Reader, Writer},
};
use serde_json::Value;
use std::{
    io,
    os::{
        fd::{AsRawFd, RawFd},
        unix::process::ExitStatusExt,
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn initial_request() -> Result<Value, String> {
    transport::nonblocking(0).map_err(|e| e.to_string())?;
    transport::nonblocking(1).map_err(|e| e.to_string())?;
    let mut reader = Reader::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(value) = reader.receive(0).map_err(|e| e.to_string())? {
            return Ok(value);
        }
        transport::poll(&[(0, libc::POLLIN)]).map_err(|e| e.to_string())?;
    }
    Err("Initial request deadline exceeded".into())
}

pub fn run(request: Request) -> Result<(), String> {
    let binary = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut initial = Writer::default();
    initial.enqueue(&request).map_err(|e| e.to_string())?;
    supervise(&binary, request, 0, 1, initial, false).map_err(|e| e.to_string())
}

/// One watchdog and one disposable guest, shared by CLI and library callers.
/// Library callers provide a private socket and run this loop on an owning
/// thread. It must outlive the guest for Linux's thread-bound parent-death signal.
pub(crate) fn supervise(
    binary: &Path,
    request: Request,
    host_input: RawFd,
    host_output: RawFd,
    mut to_guest: Writer,
    reset_signals: bool,
) -> io::Result<()> {
    let mut command = Command::new(binary);
    command
        .arg("--guest")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    use std::os::unix::process::CommandExt;
    #[cfg(target_os = "linux")]
    let parent = unsafe { libc::getpid() };
    // Only async-signal-safe operations belong between fork and exec. Reset
    // inherited masks for library guests so SIGALRM/SIGPROF can enforce limits
    // even when an embedding host blocks those signals in its threads.
    if cfg!(target_os = "linux") || reset_signals {
        unsafe {
            command.pre_exec(move || {
                if reset_signals {
                    let mut mask = std::mem::zeroed();
                    if libc::sigemptyset(&mut mask) != 0
                        || libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(io::Error::from_raw_os_error(libc::ESRCH));
                    }
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn()?;
    let outcome = (|| -> io::Result<()> {
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("Missing guest stdin"))?;
        let output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("Missing guest stdout"))?;
        transport::nonblocking(input.as_raw_fd())?;
        transport::nonblocking(output.as_raw_fd())?;
        let deadline = Instant::now() + Duration::from_millis(request.limits.wall_ms);
        let mut host = Reader::default();
        let mut guest = Reader::default();
        let mut to_host = Writer::default();
        let mut completed = false;
        let mut guest_closed = false;
        let mut guest_input_closed = false;
        let mut pending_sequence = None;
        let mut sequence = 0_u64;
        loop {
            // Never wait on guest exit or host I/O ahead of this watchdog.
            if Instant::now() >= deadline {
                let _ = child.kill();
                // Do not append a diagnostic behind a partially delivered frame.
                // Close instead: a stopped reader cannot receive a safe result.
                if !to_host.pending() {
                    to_host.enqueue(&failure(&request.execution_id, "wall_timeout",
                        "Execution deadline exceeded; dispatched host effects may already have occurred"))?;
                    to_host.send(host_output)?;
                }
                return Ok(());
            }
            if !completed
                && isolation::resident_bytes(child.id()).is_some_and(|n| n > 256 * 1024 * 1024)
            {
                let _ = child.kill();
                if !to_host.pending() {
                    to_host.enqueue(&failure(
                        &request.execution_id,
                        "memory_limit",
                        "Guest process memory ceiling exceeded",
                    ))?;
                    completed = true;
                } else {
                    return Err(io::Error::other(
                        "Guest memory ceiling exceeded during output",
                    ));
                }
            }
            // Host input is consumed even during output backpressure so closing
            // stdin cancels promptly. Unsolicited or pipelined replies are invalid.
            if let Some(reply) = host.receive(host_input)? {
                if reply["protocol"] != PROTOCOL || reply["execution_id"] != request.execution_id {
                    return Err(io::Error::other("Host identity mismatch"));
                }
                if reply["kind"] == "cancel" {
                    return Err(io::Error::other(
                        "Execution cancelled; inspect dispatched effects",
                    ));
                }
                if reply["kind"] != "reply"
                    || pending_sequence.is_none()
                    || reply["sequence"].as_u64() != pending_sequence.take()
                {
                    return Err(io::Error::other("Unexpected host reply"));
                }
                if !guest_input_closed {
                    to_guest.enqueue(&reply)?;
                }
            }
            if !guest_input_closed && flush_guest_input(&mut to_guest, input.as_raw_fd())? {
                guest_input_closed = true;
            }
            to_host.send(host_output)?;
            if completed && !to_host.pending() {
                return Ok(());
            }
            if !completed && !to_host.pending() && !guest_closed {
                match guest.receive(output.as_raw_fd()) {
                    Ok(Some(event)) => {
                        if event["protocol"] != PROTOCOL
                            || event["execution_id"] != request.execution_id
                        {
                            return Err(io::Error::other("Guest identity mismatch"));
                        }
                        match event["kind"].as_str() {
                            Some("completed") => completed = true,
                            Some("log") => (),
                            // A callback that can no longer receive a reply must
                            // never be dispatched after we observe the closed pipe.
                            Some("call") if guest_input_closed => continue,
                            Some("call") => {
                                sequence += 1;
                                if request.validate_only
                                    || pending_sequence.is_some()
                                    || event["sequence"].as_u64() != Some(sequence)
                                    || sequence > request.limits.calls as u64
                                    || !event["path"].as_str().is_some_and(|path| {
                                        request.catalog.iter().any(|allowed| allowed == path)
                                    })
                                {
                                    return Err(io::Error::other(
                                        "Invalid guest capability request",
                                    ));
                                }
                                pending_sequence = Some(sequence);
                            }
                            _ => return Err(io::Error::other("Unknown guest event")),
                        }
                        to_host.enqueue(&event)?;
                    }
                    Ok(None) => (),
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => guest_closed = true,
                    Err(e) => return Err(e),
                }
            }
            if guest_closed && !completed {
                if let Some(status) = child.try_wait()? {
                    let (kind, message) = match status.code() {
                        Some(124) => ("instruction_limit", "Ruby instruction budget exceeded"),
                        Some(125) => ("memory_limit", "Ruby allocation budget exceeded"),
                        _ if status.signal() == Some(libc::SIGPROF) || status.signal() == Some(libc::SIGXCPU) => ("cpu_limit", "Ruby CPU budget exceeded"),
                        _ if status.signal() == Some(libc::SIGALRM) => ("wall_timeout", "Ruby wall deadline exceeded; inspect dispatched effects before retrying"),
                        _ => ("guest_terminated", "Guest terminated without a result; inspect dispatched effects before retrying"),
                    };
                    to_host.enqueue(&failure(&request.execution_id, kind, message))?;
                    completed = true;
                }
            }
            let mut fds = vec![(host_input, libc::POLLIN)];
            if to_guest.pending() {
                fds.push((input.as_raw_fd(), libc::POLLOUT));
            }
            if to_host.pending() {
                fds.push((host_output, libc::POLLOUT));
            }
            if !completed && !guest_closed && !to_host.pending() {
                fds.push((output.as_raw_fd(), libc::POLLIN));
            }
            transport::poll(&fds)?;
        }
    })();
    // Reap after sending SIGKILL, on every return path. No protocol reader
    // threads retain descriptors or global stdio locks after completion.
    let _ = child.kill();
    let _ = child.wait();
    outcome
}

/// A closed stdin pipe means delivery stopped, while stdout and the
/// child's exit status remain authoritative. Other I/O errors are fatal.
fn flush_guest_input(writer: &mut Writer, input: RawFd) -> io::Result<bool> {
    match writer.send(input) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
            *writer = Writer::default();
            Ok(true)
        }
        result => result.map(|()| false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{protocol::encode_frame, Client};
    use serde_json::json;
    use std::{fs, os::unix::fs::PermissionsExt, sync::mpsc, thread};

    #[test]
    fn flushing_a_pipe_after_child_exit_closes_only_guest_input() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 42"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let write_end = child.stdin.take().unwrap();
        // Wait explicitly so the crash-before-write ordering holds on every run.
        assert_eq!(child.wait().unwrap().code(), Some(42));
        let mut writer = Writer::default();
        writer.enqueue(&Value::Null).unwrap();
        assert!(flush_guest_input(&mut writer, write_end.as_raw_fd()).unwrap());
        assert!(!writer.pending());
    }

    #[test]
    fn closed_guest_stdin_before_reply_still_reports_guest_exit() {
        let directory =
            std::env::temp_dir().join(format!("ruby-engine-closed-stdin-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let executable = directory.join("guest");
        let exit = directory.join("exit");
        let mut request = Request::new("closed-stdin", "app.wait");
        request.catalog.push("wait".into());
        let bytes = encode_frame(&request).unwrap().len();
        let call = encode_frame(&json!({
            "protocol": PROTOCOL, "execution_id": request.execution_id,
            "kind": "call", "sequence": 1, "path": "wait", "args": [],
        }))
        .unwrap()
        .into_iter()
        .map(|byte| format!("\\0{byte:03o}"))
        .collect::<String>();
        // Drain the initial frame before closing stdin. Publish the call only
        // after closing the pipe, and keep stdout open behind a test barrier
        // so the supervisor must attempt the reply before it can see EOF.
        fs::write(
            &executable,
            format!(
                "#!/bin/sh\ndd bs=1 count={bytes} >/dev/null 2>&1\nexec 0<&-\nprintf '%b' '{call}'\nwhile [ ! -f {exit:?} ]; do sleep 0.01; done\nexit 42\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let (calling, called) = mpsc::channel();
        let (finished, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let client = Client::new(executable).unwrap();
            let outcome = client.execute(request, |_, _| {
                calling.send(()).unwrap();
                Ok(Value::Null)
            });
            finished.send(outcome).unwrap();
        });
        let called = called.recv_timeout(Duration::from_secs(2));
        let before_exit = result.recv_timeout(Duration::from_millis(100));
        fs::write(exit, "").unwrap();
        worker.join().unwrap();
        let outcome = before_exit
            .is_err()
            .then(|| result.recv_timeout(Duration::from_secs(1)).unwrap());
        fs::remove_dir_all(directory).unwrap();
        called.expect("the closed guest must have requested a callback");
        let completion = outcome
            .expect("supervisor returned before the guest exited")
            .expect("guest exit must be a typed completion")
            .completion;
        assert_eq!(completion.error.unwrap().kind, "guest_terminated");
    }
}
