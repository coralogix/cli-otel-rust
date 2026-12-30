// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The demo CLI, written with the reference SDK.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{value_parser, Arg, ArgAction, ArgMatches, Command};
use cli_otel::*;
use opentelemetry::trace::{
    FutureExt, SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState,
};
use opentelemetry::Context;

fn option(name: &str) -> bool {
    std::env::var("APP_OPTIONS").is_ok_and(|options| options.split(',').any(|o| o == name))
}

fn strings(values: &[&str]) -> Value {
    Value::Array(Array::String(
        values
            .iter()
            .map(|value| value.to_string().into())
            .collect(),
    ))
}

fn command() -> Command {
    let deep = ["h", "g", "f", "e", "d", "c", "b", "a"]
        .into_iter()
        .fold(Command::new("i"), |inner, name| {
            Command::new(name).subcommand(inner)
        });
    Command::new("mycli")
        .version("1.2.3")
        .arg(Arg::new("profile").long("profile").short('p').global(true))
        .arg(
            Arg::new("verbose")
                .long("verbose")
                .short('v')
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .subcommand(
            Command::new("db")
                .alias("database")
                .subcommand_required(true)
                .subcommand(
                    Command::new("migrate")
                        .alias("mig")
                        .arg(
                            Arg::new("steps")
                                .long("steps")
                                .value_parser(value_parser!(i32)),
                        )
                        .arg(
                            Arg::new("dry-run")
                                .long("dry-run")
                                .short('n')
                                .action(ArgAction::SetTrue),
                        ),
                ),
        )
        .subcommand(Command::new("need").arg(Arg::new("token").long("token").required(true)))
        .subcommand(Command::new("exact").arg(Arg::new("file").required(true)))
        .subcommand(
            Command::new("exit").arg(
                Arg::new("code")
                    .required(true)
                    .value_parser(value_parser!(i32)),
            ),
        )
        .subcommands(["fail", "record", "children", "http"].map(Command::new))
        .subcommands(["statuses", "details", "kinds", "limits", "responses"].map(Command::new))
        .subcommand(deep)
        // Together, the names are too long for an attribute.
        .subcommand(
            Command::new(&*"long".repeat(32).leak())
                .subcommand(Command::new(&*"name".repeat(32).leak())),
        )
}

fn config() -> Config {
    let url = std::env::var("APP_URL").unwrap();
    let endpoint = || {
        let mut endpoint = Endpoint::new(url.parse().unwrap());
        if option("gzip") {
            endpoint.compression = TransportCompression::Gzip;
        }
        endpoint.headers.insert("x-own", "1".parse().unwrap());
        endpoint
            .headers
            .insert("authorization", "secret".parse().unwrap());
        endpoint
    };
    let mut config = if option("dedicated") {
        Config::from_cli_env("mycli", option("default").then_some((url.as_str(), "k")))
    } else {
        Config::from_env("mycli")
    };
    if option("endpoint") {
        config = config.with_endpoint(endpoint());
    }
    if option("provider") {
        let endpoint = endpoint();
        config = config.with_endpoint_provider(Arc::new(move || Some(endpoint.clone())));
    }
    if option("enabled") {
        config = config.with_telemetry_enabled(true);
    }
    if option("version") {
        config = config.with_service_version("9.9");
    }
    if option("logs") {
        config = config.with_command_failure_logs(true);
    }
    if option("consent_yes") || option("consent_no") {
        config = config.with_consent_callback(Arc::new(|_| option("consent_yes")));
    }
    if option("resource") {
        config = config.with_resource_attributes(vec![
            KeyValue::new("team", "x"),
            KeyValue::new("cli.account.id", "leak"),
            KeyValue::new("bad key", "x"),
            KeyValue::new("n", 4),
            KeyValue::new("f", 1.5),
            KeyValue::new("line", "a\nb"),
            KeyValue::new("list", strings(&["a", "b"])),
            KeyValue::new("service.name", "other"),
        ]);
    }
    if option("install") {
        config = config
            .with_installation_id("install-1")
            .with_installation_method("brew");
    }
    if option("coralogix") {
        config = config.with_coralogix_application("app", "sub");
    }
    if option("allow_all") {
        config = config.with_allowlist(Arc::new(|_, _, _| true));
    }
    if option("deny_some") {
        config = config.with_allowlist(Arc::new(|_, key, _| {
            ![
                "process.command_args",
                "cli.account.id",
                "os.type",
                "cli.event",
            ]
            .contains(&key.as_str())
        }));
    }
    if option("deny_all") {
        config = config.with_allowlist(Arc::new(|_, _, _| false));
    }
    if option("extension_only") {
        config = config.with_allowlist(Arc::new(|scope, _, _| scope == FieldScope::Extension));
    }
    config
        .with_bounded_command_attribute("app.format", &["json", "table"])
        .with_bounded_command_attribute("cli.auth.method", &["oauth"])
        .with_bounded_command_boolean("app.cached")
        .with_command_events(&["setup.done", "other"])
        .with_error_categories(&["auth"])
}

fn record() {
    let (first, second) = ("a".repeat(64), "b".repeat(64));
    record_attribute(KeyValue::new(
        "app.format",
        if option("bad_value") {
            "secret"
        } else {
            "json"
        },
    ));
    record_attribute(KeyValue::new("cli.auth.method", strings(&["oauth"])));
    record_attribute(KeyValue::new("app.cached", true));
    record_attribute(KeyValue::new("unregistered", "x"));
    record_attribute(KeyValue::new(
        "many",
        Value::Array(Array::I64((0..40).collect())),
    ));
    record_attribute(KeyValue::new("process.exit.code", 42));
    record_attribute(KeyValue::new("cli.command", "leak"));
    record_attribute(KeyValue::new("cli.user.id", "leak"));
    record_attribute(KeyValue::new("long", "x".repeat(257)));
    record_command_event("setup.done");
    record_command_event("unknown");
    record_account_ids(&[43, 42, 42]);
    record_user_ids(&[first.clone()]);
    record_account_user_ids(&[(42, first.clone()), (42, second), (7, first)]);
    if option("clear") {
        record_account_ids(&[-1]);
    }
}

fn children() {
    let attributes = || {
        vec![
            KeyValue::new("x", "1"),
            KeyValue::new("error.type", "auth"),
            KeyValue::new("process.pid", 1),
            KeyValue::new("cli.agent.name", "me"),
            KeyValue::new("cli.user.id", "leak"),
        ]
    };
    if let Some(mut span) = start_child_span("work", SpanKind::Internal, attributes) {
        span.add_event("step", vec![KeyValue::new("y", 2)]);
        span.set_status(Status::error("told"));
        span.end();
    }
    let attributes = || {
        vec![
            KeyValue::new("server.address", "h"),
            KeyValue::new("error.type", "z"),
        ]
    };
    if let Some(mut span) = start_child_span("ask", SpanKind::Client, attributes) {
        span.set_status(Status::Ok);
        span.end();
    }
}

fn start(name: &'static str) -> impl Span {
    start_child_span(name, SpanKind::Internal, Vec::new).unwrap()
}

fn statuses() {
    let told = || Status::error("told");
    let cases = [
        ("unset", vec![Status::Unset]),
        ("error", vec![Status::error("")]),
        ("told", vec![Status::error("line\nbreak ü")]),
        ("told, error", vec![told(), Status::error("")]),
        ("told, unset", vec![told(), Status::Unset]),
        ("told, ok", vec![told(), Status::Ok]),
        ("ok, told", vec![Status::Ok, told()]),
    ];
    for (name, statuses) in cases {
        let mut span = start(name);
        statuses
            .into_iter()
            .for_each(|status| span.set_status(status));
        span.end();
    }
}

fn time(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_micros(123_456)
}

async fn details() {
    let attributes = || {
        vec![
            KeyValue::new("app.x", "1"),
            KeyValue::new("cli.agent.name", "me"),
            KeyValue::new("cli.account.id", "leak"),
            KeyValue::new("process.pid", 1),
            KeyValue::new("bad key", 1),
            KeyValue::new("line", "a\nb"),
            KeyValue::new("n", 1.5),
        ]
    };
    let remote = SpanContext::new(
        TraceId::from(0x0af7651916cd43dd8448eb211c80319c_u128),
        SpanId::from(0xb7ad6b7169203331_u64),
        TraceFlags::SAMPLED,
        true,
        TraceState::from_key_value([("vendor", "v"), ("b", "2")]).unwrap(),
    );
    let unsampled = SpanContext::new(
        TraceId::from(1),
        SpanId::from(2),
        TraceFlags::NOT_SAMPLED,
        false,
        TraceState::NONE,
    );

    let context = Context::current_with_span(start("outer"));
    let inner = async {
        let mut inner = start("inner");
        inner.end();
        inner.span_context().clone()
    };
    let inner = inner.with_context(context.clone()).await;
    let outer = context.span();
    outer.update_name("renamed");
    outer.add_event("plain", Vec::new());
    outer.add_event_with_timestamp("free text\nas given", time(1_700_000_000), attributes());
    outer.add_link(inner, attributes());
    outer.add_link(remote, Vec::new());
    outer.add_link(unsampled.clone(), Vec::new());
    outer.end_with_timestamp(time(4_000_000_000));

    outer.update_name("late");
    outer.set_attribute(KeyValue::new("process.pid", 1));
    outer.add_event("late", Vec::new());
    outer.add_link(unsampled, Vec::new());
    outer.set_status(Status::error("late"));
    outer.end();
}

fn kinds() {
    let kinds = [
        ("internal", SpanKind::Internal),
        ("server", SpanKind::Server),
        ("client", SpanKind::Client),
        ("producer", SpanKind::Producer),
        ("consumer", SpanKind::Consumer),
    ];
    for (name, kind) in kinds {
        let attributes = || {
            vec![
                KeyValue::new("app.format", "json"),
                KeyValue::new("app.x", 1),
                KeyValue::new("process.pid", 1),
                KeyValue::new("error.type", "x"),
                KeyValue::new("cli.command", "c"),
                KeyValue::new("cli.termination.reason", "x"),
                KeyValue::new("cli.agent.name", "me"),
                KeyValue::new("cli.agent.session.id", "leak"),
                KeyValue::new("cli.account.id", 1),
                KeyValue::new("gen_ai.agent.id", "g"),
                KeyValue::new("cli.ci.provider", "c"),
                KeyValue::new("http.request.method", "GET"),
                KeyValue::new("server.address", "h"),
            ]
        };
        start_child_span(name, kind, attributes).unwrap().end();
    }
}

fn numbered(count: i64) -> Vec<KeyValue> {
    (0..count)
        .map(|i| KeyValue::new(format!("n{i}"), i))
        .collect()
}

fn limits() {
    let mut span = start_child_span("limits", SpanKind::Internal, || numbered(70)).unwrap();
    for i in 0..70 {
        span.set_attribute(KeyValue::new(format!("late{i}"), i));
    }
    for i in 0..130 {
        span.add_event(format!("e{i}"), numbered(if i == 0 { 131 } else { 0 }));
    }
    for i in 0..132 {
        span.add_link(
            span.span_context().clone(),
            numbered(if i == 0 { 133 } else { 0 }),
        );
    }
    span.end();
}

async fn responses() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let extra = |_: &reqwest::Request| {
        let mut attributes = vec![KeyValue::new("cli.agent.name", "me")];
        attributes.extend(numbered(70));
        attributes
    };
    let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
        .with(HttpMiddleware::new(extra))
        .build();
    let website = std::env::var("APP_WEBSITE").unwrap();
    for path in ["/302", "/404", "/200broken", "/503broken"] {
        if let Ok(response) = client.get(format!("{website}{path}")).send().await {
            let _ = response.bytes().await;
        }
    }
}

async fn http() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let extra = |_: &reqwest::Request| {
        vec![
            KeyValue::new("http.route", "/r"),
            KeyValue::new("server.address", "forged"),
        ]
    };
    let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
        .with(HttpMiddleware::new(extra).with_server_address(!option("hide_server")))
        .build();
    let website = std::env::var("APP_WEBSITE").unwrap();
    for (method, path) in [
        ("GET", "/200"),
        ("POST", "/503"),
        ("PURGE", "/404"),
        ("GET", "/304"),
    ] {
        let url = format!("{website}{path}?q=secret");
        if let Ok(response) = client.request(method.parse().unwrap(), url).send().await {
            let _ = response.bytes().await;
        }
    }
    let _ = client.get("http://127.0.0.1:1/x").send().await;
    let _ = client
        .get(format!("{website}/slow"))
        .timeout(Duration::from_millis(50))
        .send()
        .await;
}

async fn dispatch(matches: ArgMatches) -> Result<i32, i32> {
    match matches.subcommand() {
        Some(("fail", _)) => return Err(1),
        Some(("exit", exit)) => return Err(*exit.get_one("code").unwrap()),
        Some(("record", _)) => record(),
        Some(("children", _)) => children(),
        Some(("http", _)) => http().await,
        Some(("statuses", _)) => statuses(),
        Some(("details", _)) => details().await,
        Some(("kinds", _)) => kinds(),
        Some(("limits", _)) => limits(),
        Some(("responses", _)) => responses().await,
        _ => {}
    }
    Ok(0)
}

fn classify(result: &Result<i32, i32>) -> Outcome {
    let (termination, error_type) = match result {
        Err(3) => (Termination::Cancelled, Some("auth".into())),
        Err(4) => (Termination::Timeout, Some("not registered".into())),
        Err(5) => (Termination::Signal, None),
        _ => (Termination::Completed, Some("error".into())),
    };
    Outcome {
        exit_code: result.unwrap_or_else(|code| code),
        termination,
        error_type,
    }
}

#[tokio::main]
async fn main() {
    if option("session") {
        let session = CommandSession::start(config());
        session.in_context(async { record() }).await;
        session.finish(Outcome::completed(0)).await;
        return;
    }
    if option("background") {
        let session = CommandSession::start(config());
        let outcome = match session.parse(command()) {
            Ok(_) => Outcome {
                exit_code: 1,
                termination: Termination::Completed,
                error_type: Some("auth".into()),
            },
            Err(error) => Outcome::from_parse_error(&error),
        };
        let code = outcome.exit_code;
        if let Some(payload) = session.prepare_background(outcome).await {
            export_background(config(), &payload).await;
        }
        std::process::exit(code);
    }
    let result = run_with_classifier(
        command(),
        config(),
        |matches| dispatch(matches.clone()),
        classify,
    );
    std::process::exit(match result.await {
        Ok(code) | Err(RunError::Dispatch(code)) => code,
        Err(RunError::Parse(error)) => error.exit_code(),
    });
}
