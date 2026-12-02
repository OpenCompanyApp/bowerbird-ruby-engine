use bowerbird_ruby_engine::{
    protocol::{Limits, Request, MAX_FRAME},
    Client, Execution, HostError,
};
use serde_json::{json, Value};

fn client() -> Client {
    Client::new(env!("CARGO_BIN_EXE_ruby-engine")).unwrap()
}

fn run(source: &str, limits: Limits) -> Execution {
    let mut request = Request::new("library-test", source);
    request.limits = limits;
    client()
        .execute(request, |path, _| panic!("Unexpected callback {path}"))
        .unwrap()
}

#[test]
fn blocking_guest_runs_collections_and_preserves_structured_values() {
    let output = run(
        "puts('processing'); {rows: [3, 1, 2].sort.map { |n| n * n }, values: [{}, [], nil, false, 'é', 9007199254740993]}",
        Limits::default(),
    );
    assert!(output.completion.error.is_none());
    assert_eq!(
        output.completion.result,
        json!({"rows": [1, 4, 9], "values": [{}, [], null, false, "é", 9007199254740993_i64]})
    );
    assert_eq!(output.logs, vec![vec![json!("processing")]]);
    assert!(output.completion.usage.unwrap().instructions > 0);
}

#[test]
fn blocking_guest_dispatches_callbacks_and_preserves_explicit_diagnostics() {
    let mut request = Request::new("callback", "app.data.fetch(ctx.id).label");
    request.globals = json!({"ctx": {"id": 42}});
    request.catalog = vec!["data.fetch".into()];
    let output = client()
        .execute(request, |path, args| {
            assert_eq!(path, "data.fetch");
            assert_eq!(args, vec![json!(42)]);
            Ok(json!({"label": "row"}))
        })
        .unwrap();
    assert_eq!(output.completion.result, "row");

    let mut request = Request::new("failure", "app.data.fetch");
    request.catalog = vec!["data.fetch".into()];
    let output = client()
        .execute(request, |_, _| {
            Err(HostError::diagnostic(
                "missing_record",
                "Record is unavailable",
            ))
        })
        .unwrap();
    let error = output.completion.error.unwrap();
    assert_eq!(error.kind, "missing_record");
    assert_eq!(error.message, "Record is unavailable");
}

#[test]
fn validation_and_admission_never_dispatch_to_the_host() {
    let mut request = Request::new("validate", "app.data.fetch");
    request.validate_only = true;
    request.catalog = vec!["data.fetch".into()];
    let output = client()
        .execute(request, |_, _| panic!("Validation dispatched a callback"))
        .unwrap();
    assert_eq!(output.completion.validated_only, Some(true));
    assert!(output.completion.error.is_none());
    assert!(output.completion.result.is_null());

    let output = run("File.read('/etc/hosts')", Limits::default());
    assert_eq!(output.completion.error.unwrap().kind, "profile_error");

    let output = run("def", Limits::default());
    let error = output.completion.error.unwrap();
    assert_eq!(error.kind, "syntax_error");
    assert_eq!(error.line, Some(1));
}

#[test]
fn guest_resource_limits_return_structured_errors() {
    let cases = [
        ("'x' * 100000000", Limits::default(), "memory_limit"),
        (
            "loop {}",
            Limits {
                instructions: 100,
                ..Limits::default()
            },
            "instruction_limit",
        ),
        (
            "x = 'x' * 1000000; loop { x.reverse! }",
            Limits {
                cpu_ms: 30,
                instructions: 100_000_000,
                ..Limits::default()
            },
            "cpu_limit",
        ),
        (
            "loop {}",
            Limits {
                wall_ms: 40,
                instructions: 100_000_000,
                ..Limits::default()
            },
            "wall_timeout",
        ),
    ];
    for (source, limits, expected) in cases {
        let output = run(source, limits);
        assert_eq!(output.completion.error.unwrap().kind, expected);
    }
    assert_eq!(run("42", Limits::default()).completion.result, 42);
}

#[test]
fn caps_result_logs_and_host_frames() {
    let output = run(
        "'x' * 1000",
        Limits {
            result_bytes: 64,
            ..Limits::default()
        },
    );
    assert!(output
        .completion
        .error
        .unwrap()
        .message
        .contains("byte limit"));

    let output = run(
        "puts('one'); puts('two'); 42",
        Limits {
            log_bytes: 7,
            ..Limits::default()
        },
    );
    assert_eq!(output.logs, vec![vec![json!("one")]]);
    assert!(output
        .completion
        .error
        .unwrap()
        .message
        .contains("Log byte budget"));

    let mut request = Request::new("large", "42");
    request.globals = json!({"ctx": "x".repeat(MAX_FRAME)});
    assert!(client().execute(request, |_, _| Ok(Value::Null)).is_err());

    let mut request = Request::new("large-reply", "app.large");
    request.catalog = vec!["large".into()];
    assert!(client()
        .execute(request, |_, _| Ok(json!("x".repeat(MAX_FRAME))))
        .is_err());
}

#[test]
fn invalid_limits_and_spawn_failure_return_client_errors() {
    use bowerbird_ruby_engine::ClientError;

    let mut request = Request::new("invalid", "42");
    request.limits.wall_ms = u64::MAX;
    let result = client().execute(request, |_, _| Ok(Value::Null));
    assert!(matches!(result, Err(ClientError::InvalidRequest(_))));

    let missing = Client::new(format!(
        "{}/no-such-engine",
        env!("CARGO_BIN_EXE_ruby-engine")
    ))
    .unwrap();
    let result = missing.execute(Request::new("missing", "42"), |_, _| Ok(Value::Null));
    assert!(matches!(result, Err(ClientError::Io(_))));
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_callback_yields_without_blocking_the_runtime() {
    use bowerbird_ruby_engine::AsyncHost;
    use std::time::Duration;

    struct Host;
    impl AsyncHost for Host {
        async fn call(&self, path: &str, args: Vec<Value>) -> Result<Value, HostError> {
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(path, "data.fetch");
            assert_eq!(args, [json!(42)]);
            Ok(json!({"label": "async"}))
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut request = Request::new("async", "app.data.fetch(42).label");
        request.catalog = vec!["data.fetch".into()];
        // Spawning also verifies the execution future can cross Tokio workers.
        let output = tokio::spawn(async move { client().execute_async(request, &Host).await })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.completion.result, "async");
    });
}
