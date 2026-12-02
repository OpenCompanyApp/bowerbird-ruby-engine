//! Rust host API for the bounded mruby guest.
//!
//! [Client] launches the trusted ruby-engine executable in guest mode and
//! supervises it with the same watchdog used by the CLI. Ruby runs in a fresh
//! sandboxed process for each invocation. Enable the Tokio feature to await
//! executions and capability callbacks from a Tokio runtime with I/O and time
//! drivers. The library never owns authorization or external effects.

mod cli;
mod client;
mod guest;
mod isolation;
pub mod protocol;
mod supervisor;
mod transport;

#[doc(hidden)]
pub use cli::run_cli;
#[cfg(feature = "tokio")]
pub use client::AsyncHost;
pub use client::{Client, ClientError, Execution, HostError};
