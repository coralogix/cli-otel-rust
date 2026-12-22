// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "background-export", feature = "clap"))]

use clap::{Arg, Command};
use cli_otel::{CommandSession, Config, Endpoint, Outcome};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use prost::Message;
use std::sync::Arc;

fn config() -> Config {
    Config::from_env("test-cli")
        .with_endpoint(Endpoint::new(
            "http://127.0.0.1:12345/v1/traces".parse().unwrap(),
        ))
        .with_telemetry_enabled(true)
}

#[tokio::test]
async fn background_payload_contains_only_filtered_telemetry() {
    let mut endpoint = Endpoint::new("https://owned.example/v1/traces".parse().unwrap());
    endpoint.headers.insert(
        "authorization",
        "Bearer private-key-sentinel".parse().unwrap(),
    );
    let session = CommandSession::start(config().with_endpoint(endpoint));
    session
        .parse_from(
            Command::new("test-cli")
                .subcommand(Command::new("query").arg(Arg::new("value").long("value"))),
            ["test-cli", "query", "--value", "private-sentinel"],
        )
        .unwrap();
    session
        .in_context(async {
            cli_otel::record_attribute(cli_otel::KeyValue::new(
                "private.attribute",
                "private-sentinel",
            ));
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(1))
        .await
        .unwrap();
    let payload = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    assert_eq!(
        payload.resource_spans[0].scope_spans[0]
            .scope
            .as_ref()
            .unwrap()
            .version,
        cli_otel::VERSION
    );
    assert!(!format!("{payload:?}").contains("private-sentinel"));
    assert!(!format!("{payload:?}").contains("private-key-sentinel"));
    assert_eq!(
        payload.resource_spans[0].scope_spans[0].spans[0].name,
        "test-cli query --value"
    );
}

#[tokio::test]
async fn background_rejects_nontransferable_consent_callbacks() {
    let config = config().with_consent_callback(Arc::new(|_| true));
    let session = CommandSession::start(config);
    assert!(session
        .prepare_background(Outcome::completed(0))
        .await
        .is_none());
}

#[cfg(all(feature = "coralogix", feature = "command-failure-logs"))]
#[tokio::test]
async fn background_exports_coralogix_headers_on_spans_and_failure_logs() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let end = loop {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let length: usize = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length: ")
                        .and_then(|v| v.parse().ok())
                })
                .unwrap();
            while data.len() < end + length {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
            }
            requests.push(headers);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
        }
        requests
    });
    let config = Config::from_env("test-cli")
        .with_endpoint(Endpoint::new(
            format!("http://{address}/v1/traces").parse().unwrap(),
        ))
        .with_telemetry_enabled(true)
        .with_command_failure_logs(true)
        .with_coralogix_application("example", "usage");
    let payload = CommandSession::start(config.clone())
        .prepare_background(Outcome::completed(1))
        .await
        .unwrap();
    cli_otel::export_background(config, &payload).await;
    let requests = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    assert!(requests.iter().any(|h| h.starts_with("post /v1/traces ")));
    assert!(requests.iter().any(|h| h.starts_with("post /v1/logs ")));
    for headers in requests {
        for (name, value) in [
            ("cx-integration-agent", "cx-cli-otel-rust".to_owned()),
            (
                "cx-integration-agent-version",
                format!("v{}", cli_otel::VERSION),
            ),
            ("cx-source-integration-type", "cx-cli".to_owned()),
            ("cx-application-name", "example".to_owned()),
            ("cx-subsystem-name", "usage".to_owned()),
        ] {
            assert!(
                headers
                    .lines()
                    .any(|line| line == format!("{name}: {value}")),
                "missing {name} in {headers}"
            );
        }
        assert!(!headers.contains("authorization:"));
    }
}

#[tokio::test]
async fn background_export_never_follows_collector_redirects() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let initial = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    let initial_address = initial.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = initial.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await.unwrap();
        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{target_address}/v1/traces\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    });
    let endpoint: reqwest::Url = format!("http://{initial_address}/v1/traces")
        .parse()
        .unwrap();
    let config = Config::from_env("test-cli")
        .with_endpoint(Endpoint::new(endpoint))
        .with_telemetry_enabled(true);
    let session = CommandSession::start(config.clone());
    let payload = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    cli_otel::export_background(config, &payload).await;
    server.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn help_exits_are_distinguishable_without_exporting_input_values() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    for (args, help) in [
        (vec!["test-cli", "logs", "--help"], true),
        (vec!["test-cli", "logs", "-h"], true),
        (vec!["test-cli", "help", "logs"], true),
        (
            vec!["test-cli", "--profile=--help", "logs", "--private-sentinel"],
            false,
        ),
        (vec!["test-cli", "--version"], false),
        (vec!["test-cli", "logs", "--private-sentinel"], false),
        (vec!["test-cli", "--profile", "--help"], false),
    ] {
        let session = CommandSession::start(config());
        let command = Command::new("test-cli")
            .version("1")
            .arg(Arg::new("profile").long("profile"))
            .subcommand(Command::new("logs"));
        let error = session.parse_from(command, args).unwrap_err();
        let bytes = session
            .prepare_background(Outcome::from_parse_error(&error))
            .await
            .unwrap();
        let payload = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
        let span = &payload.resource_spans[0].scope_spans[0].spans[0];
        let flags = span
            .attributes
            .iter()
            .find(|kv| kv.key == "cli.flags")
            .and_then(|kv| kv.value.as_ref())
            .and_then(|value| value.value.as_ref());
        let marked = matches!(flags, Some(Value::ArrayValue(array)) if array.values.iter().any(|value| matches!(&value.value, Some(Value::StringValue(value)) if value == "--help")));
        assert_eq!(marked, help, "error kind: {:?}", error.kind());
        assert!(!format!("{payload:?}").contains("private-sentinel"));
    }
}

#[tokio::test]
async fn identity_fields_are_bounded_filtered_and_reserved() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    let session = CommandSession::start(
        config().with_allowlist(Arc::new(|_, key, _| key != cli_otel::CLI_USER_ID)),
    );
    session
        .in_context(async {
            cli_otel::record_account_ids(&[42, 7, 42]);
            cli_otel::record_user_ids(&["a".repeat(64)]);
            cli_otel::record_account_user_ids(&[(42, "a".repeat(64))]);
            cli_otel::record_attribute(cli_otel::KeyValue::new(
                cli_otel::CLI_ACCOUNT_ID,
                "private-key-sentinel",
            ));
            if let Some(mut child) =
                cli_otel::start_child_span("child", cli_otel::SpanKind::Internal, || {
                    vec![cli_otel::KeyValue::new(
                        cli_otel::CLI_ACCOUNT_ID,
                        "private-child-sentinel",
                    )]
                })
            {
                cli_otel::Span::end(&mut child);
            }
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    let spans = &trace.resource_spans[0].scope_spans[0].spans;
    let root = spans.iter().find(|s| s.name == "test-cli").unwrap();
    let account = root
        .attributes
        .iter()
        .find(|kv| kv.key == cli_otel::CLI_ACCOUNT_ID)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref());
    assert!(matches!(account, Some(Value::ArrayValue(array)) if array.values.len() == 2));
    assert!(!root.attributes.iter().any(|kv| [
        cli_otel::CLI_USER_ID,
        cli_otel::CLI_ACCOUNT_USER_ID
    ]
    .contains(&kv.key.as_str())));
    assert!(!format!("{trace:?}").contains("private-key-sentinel"));
    assert!(!format!("{trace:?}").contains("private-child-sentinel"));
}

#[tokio::test]
async fn identity_fields_reject_invalid_inputs() {
    let session = CommandSession::start(config());
    session
        .in_context(async {
            cli_otel::record_account_ids(&[42]);
            cli_otel::record_user_ids(&["a".repeat(64)]);
            cli_otel::record_account_user_ids(&[(42, "a".repeat(64))]);
            cli_otel::record_account_ids(&[0, 7]);
            cli_otel::record_user_ids(&["person@example.com".into()]);
            cli_otel::record_account_user_ids(&[(42, "person@example.com".into())]);
            cli_otel::record_account_ids(&[1; 33]);
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    let attrs = &trace.resource_spans[0].scope_spans[0].spans[0].attributes;
    assert!(!attrs.iter().any(|kv| [
        cli_otel::CLI_ACCOUNT_ID,
        cli_otel::CLI_USER_ID,
        cli_otel::CLI_ACCOUNT_USER_ID
    ]
    .contains(&kv.key.as_str())));
}

#[tokio::test]
async fn changing_an_identity_removes_stale_account_user_pairs() {
    let session = CommandSession::start(config());
    session
        .in_context(async {
            cli_otel::record_account_ids(&[42]);
            cli_otel::record_user_ids(&["a".repeat(64)]);
            cli_otel::record_account_user_ids(&[(42, "a".repeat(64))]);
            cli_otel::record_account_ids(&[7]);
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    let attrs = &trace.resource_spans[0].scope_spans[0].spans[0].attributes;
    assert!(attrs.iter().any(|kv| kv.key == cli_otel::CLI_ACCOUNT_ID));
    assert!(!attrs
        .iter()
        .any(|kv| kv.key == cli_otel::CLI_ACCOUNT_USER_ID));
}

#[tokio::test]
async fn identity_fields_export_multiple_known_values() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    let session = CommandSession::start(config());
    session
        .in_context(async {
            cli_otel::record_account_ids(&[123, 456, 123]);
            cli_otel::record_user_ids(&["b".repeat(64), "a".repeat(64)]);
            cli_otel::record_account_user_ids(&[(123, "a".repeat(64)), (456, "b".repeat(64))]);
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    let attrs = &trace.resource_spans[0].scope_spans[0].spans[0].attributes;
    for (key, expected) in [
        (
            cli_otel::CLI_ACCOUNT_ID,
            vec!["123".to_owned(), "456".to_owned()],
        ),
        (cli_otel::CLI_USER_ID, vec!["a".repeat(64), "b".repeat(64)]),
        (
            cli_otel::CLI_ACCOUNT_USER_ID,
            vec![
                format!("123:{}", "a".repeat(64)),
                format!("456:{}", "b".repeat(64)),
            ],
        ),
    ] {
        let value = attrs
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| kv.value.as_ref())
            .and_then(|v| v.value.as_ref());
        let Some(Value::ArrayValue(array)) = value else {
            panic!("missing {key}")
        };
        let got: Vec<_> = array
            .values
            .iter()
            .map(|v| match &v.value {
                Some(Value::StringValue(value)) => value.clone(),
                _ => panic!("not a string"),
            })
            .collect();
        assert_eq!(got, expected);
    }
}

#[tokio::test]
async fn bounded_booleans_and_product_events_are_filtered() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    for deny in [false, true] {
        let config = config()
            .with_bounded_command_boolean("cli.first_run")
            .with_command_events(&["profile_created"])
            .with_allowlist(Arc::new(move |_, key, _| {
                key != "unregistered" && (!deny || (key != "cli.first_run" && key != "cli.event"))
            }));
        let session = CommandSession::start(config);
        session
            .in_context(async {
                cli_otel::record_attribute(cli_otel::KeyValue::new("cli.first_run", true));
                cli_otel::record_attribute(cli_otel::KeyValue::new("unregistered", true));
                cli_otel::record_command_event("profile_created");
                cli_otel::record_command_event("private-event-sentinel");
            })
            .await;
        let bytes = session
            .prepare_background(Outcome::completed(0))
            .await
            .unwrap();
        let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
        let span = &trace.resource_spans[0].scope_spans[0].spans[0];
        let first = span.attributes.iter().find(|kv| kv.key == "cli.first_run");
        if deny {
            assert!(first.is_none());
            assert!(span.events.is_empty());
        } else {
            assert!(matches!(
                first
                    .and_then(|kv| kv.value.as_ref())
                    .and_then(|v| v.value.as_ref()),
                Some(Value::BoolValue(true))
            ));
            assert_eq!(span.events.len(), 1);
            assert_eq!(span.events[0].name, "profile_created");
            assert!(span.events[0].attributes.is_empty());
        }
        assert!(!format!("{trace:?}").contains("private-event-sentinel"));
        assert!(!span.attributes.iter().any(|kv| kv.key == "unregistered"));
    }
}

#[tokio::test]
async fn reserved_identity_fields_cannot_escape_through_resources_events_or_links() {
    use opentelemetry::trace::{SpanContext, SpanId, TraceFlags, TraceId, TraceState};
    let keys = [
        cli_otel::CLI_ACCOUNT_ID,
        cli_otel::CLI_USER_ID,
        cli_otel::CLI_ACCOUNT_USER_ID,
    ];
    let config = config()
        .with_resource_attributes(
            keys.iter()
                .map(|key| cli_otel::KeyValue::new(*key, "private-resource-sentinel"))
                .collect(),
        )
        .with_allowlist(Arc::new(|_, _, _| true));
    let session = CommandSession::start(config);
    session
        .in_context(async {
            cli_otel::record_account_ids(&[42]);
            cli_otel::record_user_ids(&["a".repeat(64)]);
            cli_otel::record_account_user_ids(&[(42, "a".repeat(64))]);
            let mut child =
                cli_otel::start_child_span("child", cli_otel::SpanKind::Internal, Vec::new)
                    .unwrap();
            let mut event_attrs: Vec<_> = keys
                .iter()
                .map(|key| cli_otel::KeyValue::new(*key, "private-event-sentinel"))
                .collect();
            event_attrs.push(cli_otel::KeyValue::new("safe.event", true));
            cli_otel::Span::add_event(&mut child, "safe_event", event_attrs);
            let mut link_attrs: Vec<_> = keys
                .iter()
                .map(|key| cli_otel::KeyValue::new(*key, "private-link-sentinel"))
                .collect();
            link_attrs.push(cli_otel::KeyValue::new("safe.link", true));
            let target = SpanContext::new(
                TraceId::from_bytes([1; 16]),
                SpanId::from_bytes([2; 8]),
                TraceFlags::SAMPLED,
                true,
                TraceState::default(),
            );
            cli_otel::Span::add_link(&mut child, target, link_attrs);
            cli_otel::Span::end(&mut child);
        })
        .await;
    let bytes = session
        .prepare_background(Outcome::completed(0))
        .await
        .unwrap();
    let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
    let resource = &trace.resource_spans[0];
    assert!(resource
        .resource
        .as_ref()
        .unwrap()
        .attributes
        .iter()
        .all(|kv| !keys.contains(&kv.key.as_str())));
    let spans = &resource.scope_spans[0].spans;
    let root = spans.iter().find(|span| span.name == "test-cli").unwrap();
    for key in keys {
        assert!(root.attributes.iter().any(|kv| kv.key == key));
    }
    let child = spans.iter().find(|span| span.name == "child").unwrap();
    assert_eq!(child.events.len(), 1);
    assert!(child.events[0]
        .attributes
        .iter()
        .any(|kv| kv.key == "safe.event"));
    assert_eq!(child.links.len(), 1);
    assert!(child.links[0]
        .attributes
        .iter()
        .any(|kv| kv.key == "safe.link"));
    for attrs in [&child.events[0].attributes, &child.links[0].attributes] {
        assert!(attrs.iter().all(|kv| !keys.contains(&kv.key.as_str())));
    }
    let exported = format!("{trace:?}");
    for sentinel in [
        "private-resource-sentinel",
        "private-event-sentinel",
        "private-link-sentinel",
    ] {
        assert!(!exported.contains(sentinel));
    }
}

#[tokio::test]
async fn account_user_pairs_match_final_recorded_ids_in_any_order() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    for case in 0..6 {
        let session = CommandSession::start(config());
        session
            .in_context(async {
                let user = "a".repeat(64);
                match case {
                    0 => {
                        cli_otel::record_account_ids(&[7]);
                        cli_otel::record_user_ids(std::slice::from_ref(&user));
                        cli_otel::record_account_user_ids(&[(42, user)]);
                    }
                    1 => {
                        cli_otel::record_account_user_ids(&[(42, user.clone())]);
                        cli_otel::record_account_ids(&[42]);
                        cli_otel::record_user_ids(&[user]);
                    }
                    2 => {
                        cli_otel::record_account_user_ids(&[(42, user.clone())]);
                        cli_otel::record_account_ids(&[7]);
                        cli_otel::record_account_ids(&[42]);
                        cli_otel::record_user_ids(&[user]);
                    }
                    3 => {
                        cli_otel::record_account_ids(&[7]);
                        cli_otel::record_user_ids(std::slice::from_ref(&user));
                        cli_otel::record_account_user_ids(&[(7, user.clone()), (42, user)]);
                    }
                    4 => {
                        cli_otel::record_account_user_ids(&[(42, user)]);
                    }
                    5 => {
                        cli_otel::record_account_ids(&[42]);
                        cli_otel::record_user_ids(&["b".repeat(64)]);
                        cli_otel::record_account_user_ids(&[(42, user)]);
                    }
                    _ => unreachable!(),
                }
            })
            .await;
        let bytes = session
            .prepare_background(Outcome::completed(0))
            .await
            .unwrap();
        let trace = ExportTraceServiceRequest::decode(bytes.as_slice()).unwrap();
        let attrs = &trace.resource_spans[0].scope_spans[0].spans[0].attributes;
        let pairs = attrs
            .iter()
            .find(|kv| kv.key == cli_otel::CLI_ACCOUNT_USER_ID)
            .and_then(|kv| kv.value.as_ref())
            .and_then(|v| v.value.as_ref());
        match case {
            0 | 4 | 5 => assert!(pairs.is_none(), "case {case} exported an ungrounded pair"),
            1 | 2 => assert!(
                matches!(pairs, Some(Value::ArrayValue(values)) if values.values.len() == 1 && matches!(&values.values[0].value, Some(Value::StringValue(pair)) if pair.starts_with("42:"))),
                "case {case} lost a valid pair"
            ),
            3 => assert!(
                matches!(pairs, Some(Value::ArrayValue(values)) if values.values.len() == 1 && matches!(&values.values[0].value, Some(Value::StringValue(pair)) if pair.starts_with("7:"))),
                "case {case} exported invalid pairs"
            ),
            _ => unreachable!(),
        }
    }
}
