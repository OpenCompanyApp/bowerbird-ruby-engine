#![cfg(feature = "tokio")]

use bowerbird_ruby_engine::{protocol::Request, AsyncHost, Client, ClientError, HostError};
use serde_json::Value;
use std::{
    future::{pending, poll_fn, Future},
    process::{self, Command},
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
    time::{Duration, Instant},
};

struct WaitingHost(AtomicBool);

impl AsyncHost for WaitingHost {
    async fn call(&self, _: &str, _: Vec<Value>) -> Result<Value, HostError> {
        self.0.store(true, Ordering::Relaxed);
        pending().await
    }
}

fn guest_pid() -> Option<i32> {
    // Each integration test binary is a separate host process. This binary
    // runs one lifecycle test, so its only child with --guest is our guest.
    let output = Command::new("/bin/ps")
        .args(["-ax", "-o", "pid=", "-o", "ppid=", "-o", "command="])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let parent = fields.next()?.parse::<u32>().ok()?;
            (parent == process::id()
                && fields.next()? == env!("CARGO_BIN_EXE_ruby-engine")
                && fields.next()? == "--guest")
                .then_some(pid)
        })
}

#[test]
fn drop_deadline_and_abnormal_exit_leave_the_host_alive() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let client = Client::new(env!("CARGO_BIN_EXE_ruby-engine")).unwrap();
        let host = WaitingHost(AtomicBool::new(false));
        let mut request = Request::new("drop", "app.wait");
        request.catalog = vec!["wait".into()];
        request.limits.wall_ms = 15_000;
        let mut execution = Box::pin(client.execute_async(request, &host));
        tokio::time::timeout(
            Duration::from_secs(3),
            poll_fn(|cx| {
                assert!(execution.as_mut().poll(cx).is_pending());
                if host.0.load(Ordering::Relaxed) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("Guest should be waiting on the callback");
        let pid = guest_pid().expect("Ruby must run in a separate process");
        drop(execution);
        let deadline = Instant::now() + Duration::from_secs(2);
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                Instant::now() < deadline,
                "Dropped execution left a live or unreaped guest"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );

        let mut request = Request::new("deadline", "app.wait");
        request.catalog = vec!["wait".into()];
        request.limits.wall_ms = 300;
        let started = Instant::now();
        match client.execute_async(request, &host).await {
            Err(ClientError::DeadlineExceeded) => {}
            Ok(execution) => assert_eq!(execution.completion.error.unwrap().kind, "wall_timeout"),
            Err(error) => panic!("Unexpected timeout outcome: {error}"),
        }
        assert!(started.elapsed() < Duration::from_secs(2));

        let deadline = Instant::now() + Duration::from_secs(2);
        while guest_pid().is_some() {
            assert!(Instant::now() < deadline, "Deadline left a live guest");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Simulate abnormal guest termination at the process boundary.
        // The worker must classify the exit and allow a fresh invocation.
        struct KillGuest;
        impl AsyncHost for KillGuest {
            async fn call(&self, _: &str, _: Vec<Value>) -> Result<Value, HostError> {
                let pid = guest_pid().unwrap();
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                pending().await
            }
        }
        let mut request = Request::new("crash", "app.wait");
        request.catalog = vec!["wait".into()];
        let execution = client.execute_async(request, &KillGuest).await.unwrap();
        assert_eq!(execution.completion.error.unwrap().kind, "guest_terminated");
        let fresh = client
            .execute_async(Request::new("fresh", "42"), &host)
            .await
            .unwrap();
        assert_eq!(fresh.completion.result, 42);
    });
}
