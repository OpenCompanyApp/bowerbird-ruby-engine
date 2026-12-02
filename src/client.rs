use crate::{
    protocol::{
        check_nesting, encode_frame, CallbackResponse, Completion, EventFrame, GuestEvent, Request,
        PROTOCOL,
    },
    supervisor,
    transport::{self, Reader, Writer},
};
use serde_json::Value;
use std::{
    error::Error,
    fmt,
    io::{self, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::{Arc, OnceLock},
    thread,
    time::{Duration, Instant},
};

/// A safe, host-authored diagnostic to return to Ruby. Provider exception text
/// and credentials belong in the application's private trace.
#[derive(Debug)]
pub struct HostError {
    code: Option<String>,
    message: String,
}

impl HostError {
    /// Return a generic failure when the underlying error is private.
    pub fn private() -> Self {
        Self {
            code: None,
            message: "Capability failed; inspect the host trace before retrying.".into(),
        }
    }

    /// Return a guest-visible diagnostic. An invalid code is omitted.
    pub fn diagnostic(code: impl Into<String>, safe_message: impl Into<String>) -> Self {
        let code = code.into();
        let valid = code.len() <= 63
            && code.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        Self {
            code: valid.then_some(code),
            message: safe_message.into(),
        }
    }
}

/// A host-side failure. Guest failures are reported in [Execution::completion].
#[derive(Debug)]
pub enum ClientError {
    InvalidRequest(String),
    Io(io::Error),
    Protocol(&'static str),
    DeadlineExceeded,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "Invalid Ruby request: {message}"),
            Self::Io(error) => write!(f, "Ruby engine I/O failed: {error}"),
            Self::Protocol(message) => write!(f, "Ruby engine protocol error: {message}"),
            Self::DeadlineExceeded => f.write_str(
                "Ruby host deadline exceeded; inspect dispatched effects before retrying",
            ),
        }
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The guest's terminal outcome, bounded structured logs, and host elapsed time.
#[derive(Debug)]
pub struct Execution {
    pub completion: Completion,
    pub logs: Vec<Vec<Value>>,
    pub wall_time: Duration,
}

/// Async capability dispatch on the calling Tokio task. Futures must yield
/// during I/O. The host owns all authorization, external deadlines, and effects.
#[cfg(feature = "tokio")]
pub trait AsyncHost: Sync {
    fn call(
        &self,
        capability: &str,
        args: Vec<Value>,
    ) -> impl std::future::Future<Output = Result<Value, HostError>> + Send;
}

/// Launches a fresh, supervised guest for each invocation. The configured
/// absolute path must point to a trusted, matching ruby-engine build.
#[derive(Clone, Debug)]
pub struct Client {
    binary: PathBuf,
}

impl Client {
    /// Configure an absolute path to the engine executable. Only trusted
    /// application configuration should select this path.
    pub fn new(binary: impl Into<PathBuf>) -> Result<Self, ClientError> {
        let binary = binary.into();
        if !binary.is_absolute() {
            return Err(ClientError::InvalidRequest(
                "Engine path must be absolute".into(),
            ));
        }
        Ok(Self { binary })
    }

    /// Run one request. The watchdog stops the guest at its deadline even if
    /// the synchronous callback is still running. A synchronous callback must
    /// enforce its own I/O deadline because Rust cannot interrupt arbitrary
    /// caller code. Cancellation cannot undo already-dispatched effects.
    pub fn execute(
        &self,
        request: Request,
        mut call: impl FnMut(&str, Vec<Value>) -> Result<Value, HostError>,
    ) -> Result<Execution, ClientError> {
        let (mut socket, mut session) = self.start(request)?;
        let fd = socket.as_raw_fd();
        let mut reader = Reader::default();
        loop {
            let frame = loop {
                time_left(session.io_deadline)?;
                match reader
                    .receive(fd)
                    .map_err(|error| session.disconnected(error))?
                {
                    Some(frame) => break frame,
                    None => transport::poll(&[(fd, libc::POLLIN)])?,
                }
            };
            match session.event(serde_json::from_value(frame).map_err(invalid_event)?)? {
                GuestEvent::Call(callback) => {
                    time_left(session.callback_deadline)?;
                    let outcome = call(&callback.path, callback.args);
                    time_left(session.callback_deadline)?;
                    let mut writer = Writer::default();
                    writer.enqueue(&session.reply(callback.sequence, outcome)?)?;
                    while writer.pending() {
                        time_left(session.io_deadline)?;
                        writer
                            .send_with(|bytes| socket.write(bytes))
                            .map_err(|error| session.disconnected(error))?;
                        if writer.pending() {
                            transport::poll(&[(fd, libc::POLLOUT)])?;
                        }
                    }
                }
                GuestEvent::Completed(completion) => return Ok(session.finish(completion)),
                GuestEvent::Log { values } => session.push_log(values)?,
            }
        }
    }

    /// Run one request on a Tokio runtime with I/O and time enabled. Dropping
    /// this future closes its control socket and the watchdog kills and reaps
    /// the guest, including while a callback is pending.
    #[cfg(feature = "tokio")]
    pub async fn execute_async(
        &self,
        request: Request,
        host: &impl AsyncHost,
    ) -> Result<Execution, ClientError> {
        use tokio::{io::AsyncWriteExt, time::timeout_at};

        let (socket, mut session) = self.start(request)?;
        let mut socket = tokio::net::UnixStream::from_std(socket)?;
        let mut reader = Reader::default();
        timeout_at(session.io_deadline.into(), async {
            loop {
                match session.next_event(&socket, &mut reader).await? {
                    GuestEvent::Call(callback) => {
                        time_left(session.callback_deadline)?;
                        let outcome = tokio::select! {
                            // A terminal event can arrive while a callback
                            // waits forever. Cancel the future on guest exit.
                            biased;
                            event = session.next_event(&socket, &mut reader) => match event? {
                                GuestEvent::Completed(completion) => return Ok(session.finish(completion)),
                                _ => return Err(ClientError::Protocol("Unexpected event during callback")),
                            },
                            result = timeout_at(session.callback_deadline.into(), host.call(&callback.path, callback.args)) =>
                                result.map_err(|_| ClientError::DeadlineExceeded)?,
                        };
                        time_left(session.callback_deadline)?;
                        let bytes = encode_frame(&session.reply(callback.sequence, outcome)?)?;
                        socket.write_all(&bytes).await
                            .map_err(|error| session.disconnected(error))?;
                    }
                    GuestEvent::Completed(completion) => return Ok(session.finish(completion)),
                    GuestEvent::Log { values } => session.push_log(values)?,
                }
            }
        })
        .await
        .map_err(|_| ClientError::DeadlineExceeded)?
    }

    /// Validate and frame the request before starting the process owner.
    /// The socket carries one event or reply at a time and doubles as the
    /// cancellation channel. The supervisor owns guest cleanup on every exit.
    fn start(&self, request: Request) -> Result<(UnixStream, Session), ClientError> {
        request.validate().map_err(ClientError::InvalidRequest)?;
        check_nesting(&request.globals, 1)?;
        let mut initial = Writer::default();
        initial.enqueue(&request)?;
        let (client, server) = UnixStream::pair()?;
        client.set_nonblocking(true)?;
        server.set_nonblocking(true)?;

        let started = Instant::now();
        let callback_deadline = started + Duration::from_millis(request.limits.wall_ms);
        let supervisor_error = Arc::new(OnceLock::new());
        let session = Session {
            execution_id: request.execution_id.clone(),
            started,
            callback_deadline,
            // Allow startup and transit for the guest's own timeout diagnostic.
            io_deadline: callback_deadline + Duration::from_secs(1),
            logs: Vec::new(),
            log_bytes_left: request.limits.log_bytes,
            supervisor_error: Arc::clone(&supervisor_error),
        };
        let binary = self.binary.clone();
        thread::Builder::new()
            .name("ruby-supervisor".into())
            .spawn(move || {
                let fd = server.as_raw_fd();
                // The embedding process may use the default SIGPIPE disposition.
                // Contain EPIPE on this thread without changing process-wide signals.
                if let Err(error) = block_sigpipe()
                    .and_then(|()| supervisor::supervise(&binary, request, fd, fd, initial, true))
                {
                    let _ = supervisor_error.set(error);
                }
                drop(server);
            })?;
        Ok((client, session))
    }
}

struct Session {
    execution_id: String,
    started: Instant,
    callback_deadline: Instant,
    io_deadline: Instant,
    logs: Vec<Vec<Value>>,
    log_bytes_left: usize,
    supervisor_error: Arc<OnceLock<io::Error>>,
}

impl Session {
    fn event(&self, frame: EventFrame) -> Result<GuestEvent, ClientError> {
        if frame.protocol != PROTOCOL || frame.execution_id != self.execution_id {
            return Err(ClientError::Protocol("Engine identity mismatch"));
        }
        // The supervisor already checked catalog membership and sequence.
        Ok(frame.event)
    }

    #[cfg(feature = "tokio")]
    async fn next_event(
        &self,
        socket: &tokio::net::UnixStream,
        reader: &mut Reader,
    ) -> Result<GuestEvent, ClientError> {
        loop {
            let frame = socket
                .async_io(tokio::io::Interest::READABLE, || {
                    reader.try_receive(socket.as_raw_fd())
                })
                .await
                .map_err(|error| self.disconnected(error))?;
            if let Some(frame) = frame {
                return self.event(serde_json::from_value(frame).map_err(invalid_event)?);
            }
        }
    }

    fn reply(
        &self,
        sequence: u64,
        outcome: Result<Value, HostError>,
    ) -> Result<CallbackResponse, ClientError> {
        let (ok, value, code, message) = match outcome {
            Ok(value) => (true, value, None, None),
            Err(error) => (false, Value::Null, error.code, Some(error.message)),
        };
        check_nesting(&value, 1)?;
        Ok(CallbackResponse {
            protocol: PROTOCOL.into(),
            execution_id: self.execution_id.clone(),
            sequence,
            ok,
            value,
            code,
            message,
        })
    }

    fn push_log(&mut self, values: Vec<Value>) -> Result<(), ClientError> {
        // Bound cumulative logs even if the guest emits many small frames.
        let encoded_size = encode_frame(&values)?.len() - 4;
        self.log_bytes_left = self
            .log_bytes_left
            .checked_sub(encoded_size)
            .ok_or(ClientError::Protocol("Engine log budget exceeded"))?;
        self.logs.push(values);
        Ok(())
    }

    fn finish(self, completion: Completion) -> Execution {
        Execution {
            completion,
            logs: self.logs,
            wall_time: self.started.elapsed(),
        }
    }

    fn disconnected(&self, error: io::Error) -> ClientError {
        match self.supervisor_error.get() {
            Some(source) => ClientError::Io(io::Error::new(source.kind(), source.to_string())),
            None => ClientError::Io(error),
        }
    }
}

fn invalid_event(_: serde_json::Error) -> ClientError {
    ClientError::Protocol("Malformed engine event")
}

fn time_left(deadline: Instant) -> Result<(), ClientError> {
    if Instant::now() >= deadline {
        return Err(ClientError::DeadlineExceeded);
    }
    Ok(())
}

fn block_sigpipe() -> io::Result<()> {
    unsafe {
        let mut mask = std::mem::zeroed();
        if libc::sigemptyset(&mut mask) != 0 || libc::sigaddset(&mut mask, libc::SIGPIPE) != 0 {
            return Err(io::Error::last_os_error());
        }
        let status = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
    }
    Ok(())
}
