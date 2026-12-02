//! Bounded framing shared by the supervisor and guest. The protocol contains
//! application data, never workspace authority, credentials or VM pointers.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};

pub const PROTOCOL: &str = "ruby-local-v1";
pub const PROFILE: &str = "opencompany-code-v1";
pub const MAX_FRAME: usize = 8 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub memory_bytes: usize,
    pub instructions: u64,
    pub wall_ms: u64,
    #[serde(default = "cpu_budget")]
    pub cpu_ms: u64,
    pub source_bytes: usize,
    pub result_bytes: usize,
    pub calls: usize,
    pub log_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 32 * 1024 * 1024,
            instructions: 10_000_000,
            wall_ms: 5_000,
            cpu_ms: cpu_budget(),
            source_bytes: 256 * 1024,
            result_bytes: 1024 * 1024,
            calls: 50,
            log_bytes: 64 * 1024,
        }
    }
}

fn cpu_budget() -> u64 {
    1000
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: String,
    pub profile: String,
    pub execution_id: String,
    pub source: String,
    #[serde(default = "filename")]
    pub filename: String,
    #[serde(default)]
    pub validate_only: bool,
    #[serde(default = "empty_object")]
    pub globals: Value,
    #[serde(default)]
    pub catalog: Vec<String>,
    #[serde(default)]
    pub limits: Limits,
}
fn filename() -> String {
    "opencompany-code.rb".into()
}
fn empty_object() -> Value {
    serde_json::json!({})
}

/// One event from the supervised guest. The envelope identifies the execution
/// before a host dispatches a capability or accepts output.
#[derive(Debug, Deserialize, Serialize)]
pub struct EventFrame {
    pub protocol: String,
    pub execution_id: String,
    #[serde(flatten)]
    pub event: GuestEvent,
}

/// The guest emits one terminal event, with zero or more calls or logs before it.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestEvent {
    Call(CallbackRequest),
    Log { values: Vec<Value> },
    Completed(Completion),
}

/// One request for a catalogued capability, with its one-based sequence.
#[derive(Debug, Deserialize, Serialize)]
pub struct CallbackRequest {
    pub sequence: u64,
    pub path: String,
    pub args: Vec<Value>,
}

/// The host reply must echo the execution identity and the call sequence.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename = "reply")]
pub struct CallbackResponse {
    pub protocol: String,
    pub execution_id: String,
    pub sequence: u64,
    pub ok: bool,
    #[serde(default)]
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Terminal guest outcome. Early supervisor failures may omit profile and usage.
#[derive(Debug, Deserialize, Serialize)]
pub struct Completion {
    pub profile: Option<String>,
    pub validated_only: Option<bool>,
    #[serde(default)]
    pub result: Value,
    pub error: Option<GuestError>,
    pub usage: Option<Usage>,
}

/// Structured guest or supervisor diagnostic. Guest text may contain untrusted data.
#[derive(Debug, Deserialize, Serialize)]
pub struct GuestError {
    #[serde(rename = "type")]
    pub kind: String,
    pub message: String,
    pub source: Option<String>,
    pub line: Option<i32>,
    pub column: Option<i32>,
}

/// Measured guest usage when available.
#[derive(Debug, Deserialize, Serialize)]
pub struct Usage {
    pub peak_memory_bytes: usize,
    pub instructions: u64,
    pub calls: usize,
    pub cpu_ms: Option<f64>,
}

impl Request {
    /// Build a request with the current protocol, profile and default budgets.
    pub fn new(execution_id: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            protocol: PROTOCOL.into(),
            profile: PROFILE.into(),
            execution_id: execution_id.into(),
            source: source.into(),
            filename: filename(),
            validate_only: false,
            globals: empty_object(),
            catalog: Vec::new(),
            limits: Limits::default(),
        }
    }

    /// Check host-supplied input against the engine's admission ceilings.
    pub fn validate(&self) -> Result<(), String> {
        if self.protocol != PROTOCOL || self.profile != PROFILE {
            return Err("Unsupported protocol/profile".into());
        }
        if self.execution_id.is_empty() || self.execution_id.len() > 128 {
            return Err("Invalid execution identity".into());
        }
        let l = &self.limits;
        if !(1024 * 1024..=128 * 1024 * 1024).contains(&l.memory_bytes)
            || l.instructions == 0
            || l.instructions > 100_000_000
            || !(1..=300_000).contains(&l.wall_ms)
            || !(1..=30_000).contains(&l.cpu_ms)
            || l.source_bytes == 0
            || l.source_bytes > 1024 * 1024
            || l.result_bytes == 0
            || l.result_bytes > 4 * 1024 * 1024
            || l.calls > 100
            || l.log_bytes > 1024 * 1024
        {
            return Err("Resource profile exceeds engine ceilings".into());
        }
        if self.source.len() > l.source_bytes || self.source.contains('\0') {
            return Err("Invalid or oversized source".into());
        }
        if self.filename.len() > 128
            || !self
                .filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(
                "Source name must be a short logical filename, not a filesystem path".into(),
            );
        }
        if !self
            .globals
            .as_object()
            .is_some_and(|globals| globals.keys().all(|key| key == "ctx"))
        {
            return Err("Only the data-only ctx input is supported".into());
        }
        if self.catalog.len() > 50000
            || self.catalog.iter().any(|path| {
                path.len() > 256
                    || path.is_empty()
                    || !path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
        {
            return Err("Invalid capability catalog".into());
        }
        Ok(())
    }
}

pub(crate) fn frame_size(header: [u8; 4]) -> io::Result<usize> {
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Frame size limit",
        ));
    }
    Ok(size)
}

/// Read one length-prefixed JSON value, checking the byte cap before allocation.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Value> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let mut data = vec![0; frame_size(header)?];
    reader.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Encode one length-prefixed JSON value within the frame ceiling.
pub fn write_frame(writer: &mut impl Write, value: &Value) -> io::Result<()> {
    check_nesting(value, 0)?;
    writer.write_all(&encode_frame(value)?)?;
    writer.flush()
}

// A caller may build a Value in Rust without serde_json's decoder recursion
// check. Bound nesting before passing any such value to the serializer.
pub(crate) fn check_nesting(value: &Value, depth: usize) -> io::Result<()> {
    if depth > 80 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Frame nesting limit",
        ));
    }
    match value {
        Value::Array(values) => values.iter().try_for_each(|v| check_nesting(v, depth + 1)),
        Value::Object(values) => values
            .values()
            .try_for_each(|v| check_nesting(v, depth + 1)),
        _ => Ok(()),
    }
}

pub(crate) fn encode_frame(value: &impl Serialize) -> io::Result<Vec<u8>> {
    struct Frame(Vec<u8>);

    impl Write for Frame {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.len() > MAX_FRAME + 4 - self.0.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Frame size limit",
                ));
            }
            self.0.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut frame = Frame(vec![0; 4]);
    serde_json::to_writer(&mut frame, value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let size = (frame.0.len() - 4) as u32;
    frame.0[..4].copy_from_slice(&size.to_be_bytes());
    Ok(frame.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_preserves_false_null_empty_objects_and_unicode() {
        let value =
            serde_json::json!({"empty": {}, "list": [], "nil": null, "false": false, "utf8": "é"});
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &value).unwrap();
        assert_eq!(read_frame(&mut &bytes[..]).unwrap(), value);
    }
    #[test]
    fn rejects_oversized_header_before_payload_allocation() {
        assert!(read_frame(&mut &u32::MAX.to_be_bytes()[..]).is_err());
    }
}
