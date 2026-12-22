// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

use clap::{Arg, Command};
use cli_otel::{run, CommandSession, Config, Endpoint, Outcome, TransportCompression};
#[cfg(feature = "command-failure-logs")]
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use prost::Message;
use reqwest::Url;
use std::io::ErrorKind;
#[cfg(feature = "command-failure-logs")]
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn exports_span_to_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let endpoint = Url::parse(&format!("http://{address}/v1/traces")).expect("url");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut data = Vec::new();
        loop {
            let mut chunk = [0_u8; 4096];
            let read = stream.read(&mut chunk).await.expect("read");
            if read == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..read]);
            if data.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let split = data
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("header split")
            + 4;
        let headers = String::from_utf8_lossy(&data[..split]);
        let length = headers
            .lines()
            .find_map(|line| {
                let lower = line.to_ascii_lowercase();
                lower
                    .strip_prefix("content-length: ")
                    .and_then(|size| size.trim().parse::<usize>().ok())
            })
            .expect("content length");
        let mut body = data[split..].to_vec();
        while body.len() < length {
            let mut chunk = vec![0_u8; length - body.len()];
            match stream.read_exact(&mut chunk).await {
                Ok(_) => body.extend_from_slice(&chunk),
                Err(error) if error.kind() == ErrorKind::UnexpectedEof => break,
                Err(error) => panic!("read body: {error}"),
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await
            .expect("write response");
        body
    });

    let mut endpoint_config = Endpoint::new(endpoint);
    endpoint_config.compression = TransportCompression::None;
    let config = Config::from_env("test-cli")
        .with_endpoint(endpoint_config)
        .with_telemetry_enabled(true)
        .with_resource_attributes(vec![cli_otel::KeyValue::new("secret.resource", "hidden")])
        .with_allowlist(Arc::new(|_, key, _| !key.starts_with("secret.")));

    let session = CommandSession::start(config);
    session
        .parse_from(
            Command::new("test-cli")
                .arg(Arg::new("profile").long("profile").short('p'))
                .subcommand(
                    Command::new("logs")
                        .subcommand(Command::new("query").arg(Arg::new("query").long("query"))),
                ),
            [
                "test-cli",
                "-p",
                "private-profile-sentinel",
                "logs",
                "query",
                "--query",
                "private-query-sentinel",
            ],
        )
        .expect("parse");
    session
        .in_context(async {
            cli_otel::record_attribute(cli_otel::KeyValue::new("secret.extension", "hidden"));
            if let Some(mut child) =
                cli_otel::start_child_span("child", cli_otel::SpanKind::Client, || {
                    vec![cli_otel::KeyValue::new("secret.child", "hidden")]
                })
            {
                cli_otel::Span::end(&mut child);
            }
        })
        .await;
    session.finish(Outcome::completed(0)).await;

    let body = server.await.expect("server join");
    let request = ExportTraceServiceRequest::decode(body.as_slice()).expect("decode trace body");
    assert_eq!(request.resource_spans.len(), 1);
    let resource = &request.resource_spans[0];
    assert!(!resource
        .resource
        .as_ref()
        .unwrap()
        .attributes
        .iter()
        .any(|kv| kv.key == "secret.resource"));
    assert!(resource.scope_spans[0].spans.iter().all(|span| span
        .attributes
        .iter()
        .all(|kv| !kv.key.starts_with("secret."))));
    let span = resource.scope_spans[0]
        .spans
        .iter()
        .find(|span| span.name.starts_with("test-cli logs query"))
        .expect("command span");
    let attribute = |key: &str| {
        span.attributes
            .iter()
            .find(|a| a.key == key)
            .and_then(|a| a.value.as_ref())
            .and_then(|v| v.value.as_ref())
            .expect("attribute")
    };
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    assert_eq!(
        attribute("cli.command"),
        &Value::StringValue("logs query".into())
    );
    assert_eq!(
        attribute("cli.flags"),
        &Value::ArrayValue(opentelemetry_proto::tonic::common::v1::ArrayValue {
            values: vec![
                opentelemetry_proto::tonic::common::v1::AnyValue {
                    value: Some(Value::StringValue("--profile".into()))
                },
                opentelemetry_proto::tonic::common::v1::AnyValue {
                    value: Some(Value::StringValue("--query".into()))
                },
            ]
        })
    );
    use std::io::IsTerminal;
    assert_eq!(
        attribute("process.interactive"),
        &Value::BoolValue(std::io::stdin().is_terminal())
    );
    assert!(!format!("{request:?}").contains("private-profile-sentinel"));
    assert!(!format!("{request:?}").contains("private-query-sentinel"));
}

#[tokio::test]
async fn slow_collector_cannot_block_past_export_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let endpoint = Url::parse(&format!("http://{address}/v1/traces")).expect("url");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 2048];
        let _ = stream.read(&mut request).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let config = Config::from_env("test-cli")
        .with_endpoint(Endpoint::new(endpoint))
        .with_timeout(Duration::from_secs(1))
        .with_telemetry_enabled(true);
    let started = Instant::now();
    let result = run(
        Command::new("test-cli").subcommand(Command::new("ping")),
        config,
        |_| async { Ok::<i32, std::io::Error>(0) },
    )
    .await;

    assert!(result.is_ok());
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "export exceeded its one-second bound: {:?}",
        started.elapsed()
    );
    server.abort();
}

#[cfg(feature = "command-failure-logs")]
#[tokio::test]
async fn exports_correlated_failure_logs_with_and_without_gzip() {
    for (compression, scoped, provider) in [
        (TransportCompression::None, false, false),
        (TransportCompression::Gzip, false, false),
        (TransportCompression::None, true, false),
        (TransportCompression::Gzip, true, false),
        (TransportCompression::None, true, true),
        (TransportCompression::Gzip, true, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut data = Vec::new();
                let split = loop {
                    let mut chunk = [0_u8; 4096];
                    let n = stream.read(&mut chunk).await.expect("read");
                    assert!(n > 0);
                    data.extend_from_slice(&chunk[..n]);
                    if let Some(position) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break position + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&data[..split]).into_owned();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .expect("content length");
                while data.len() < split + length {
                    let mut chunk = [0_u8; 4096];
                    let n = stream.read(&mut chunk).await.expect("read body");
                    assert!(n > 0);
                    data.extend_from_slice(&chunk[..n]);
                }
                requests.push((headers, data[split..split + length].to_vec()));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                    .await
                    .expect("response");
            }
            requests
        });
        let mut endpoint =
            Endpoint::new(Url::parse(&format!("http://{address}/v1/traces")).unwrap());
        endpoint.compression = compression;
        let config = if scoped {
            Config::from_cli_env("test-cli", None)
        } else {
            Config::from_env("test-cli")
        };
        let config = if provider {
            config.with_endpoint_provider(Arc::new(move || Some(endpoint.clone())))
        } else {
            config.with_endpoint(endpoint)
        };
        let config = config
            .with_telemetry_enabled(true)
            .with_command_failure_logs(true)
            .with_error_categories(&["auth"])
            .with_allowlist(Arc::new(move |_, key, _| {
                !matches!(compression, TransportCompression::Gzip) || key != "process.command_args"
            }));
        #[cfg(feature = "coralogix")]
        let config = config.with_coralogix_application("example", "usage");
        let result = cli_otel::run_with_classifier(
            Command::new("test-cli"),
            config,
            |_| async {
                cli_otel::record_attribute(cli_otel::KeyValue::new(
                    "error.type",
                    "private-override-sentinel",
                ));
                Err::<i32, _>(std::io::Error::other("private failure detail"))
            },
            |_| cli_otel::Outcome {
                exit_code: 1,
                termination: cli_otel::Termination::Completed,
                error_type: Some(
                    if matches!(compression, TransportCompression::Gzip) {
                        "private-sentinel"
                    } else {
                        "auth"
                    }
                    .into(),
                ),
            },
        )
        .await;
        assert!(result.is_err());
        let requests = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("both requests")
            .expect("server");
        for (headers, _) in &requests {
            let headers = headers.to_ascii_lowercase();
            assert!(!headers.contains("authorization:"));
            #[cfg(feature = "coralogix")]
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
            #[cfg(not(feature = "coralogix"))]
            assert!(!headers.contains("cx-integration-agent:"));
        }
        let (headers, body) = requests
            .iter()
            .find(|(headers, _)| headers.starts_with("POST /v1/logs "))
            .expect("failure log request");
        let mut decoded = Vec::new();
        if matches!(compression, TransportCompression::Gzip) {
            assert!(headers
                .to_ascii_lowercase()
                .contains("content-encoding: gzip"));
            flate2::read::GzDecoder::new(body.as_slice())
                .read_to_end(&mut decoded)
                .expect("gzip log");
        } else {
            decoded = body.clone();
        }
        let logs = ExportLogsServiceRequest::decode(decoded.as_slice()).expect("OTLP logs");
        let record = &logs.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(record.severity_text, "ERROR");
        let (traces_headers, traces_body) = requests
            .iter()
            .find(|(headers, _)| headers.starts_with("POST /v1/traces "))
            .expect("trace request");
        let traces_bytes = if matches!(compression, TransportCompression::Gzip) {
            assert!(traces_headers
                .to_ascii_lowercase()
                .contains("content-encoding: gzip"));
            let mut decoded_traces = Vec::new();
            flate2::read::GzDecoder::new(traces_body.as_slice())
                .read_to_end(&mut decoded_traces)
                .expect("gzip traces");
            decoded_traces
        } else {
            traces_body.clone()
        };
        let traces =
            ExportTraceServiceRequest::decode(traces_bytes.as_slice()).expect("OTLP traces");
        let span = &traces.resource_spans[0].scope_spans[0].spans[0];
        assert_eq!(record.trace_id, span.trace_id);
        assert_eq!(record.span_id, span.span_id);
        let expected_category = if matches!(compression, TransportCompression::Gzip) {
            "error"
        } else {
            "auth"
        };
        for attrs in [&span.attributes, &record.attributes] {
            let error_types: Vec<_> = attrs.iter().filter(|kv| kv.key == "error.type").collect();
            assert_eq!(error_types.len(), 1);
            assert!(
                matches!(error_types[0].value.as_ref().and_then(|v| v.value.as_ref()), Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(value)) if value == expected_category)
            );
        }
        assert!(!format!("{traces:?}{logs:?}").contains("private-sentinel"));
        assert!(!format!("{traces:?}{logs:?}").contains("private-override-sentinel"));
        let has_args = |attributes: &[opentelemetry_proto::tonic::common::v1::KeyValue]| {
            attributes
                .iter()
                .any(|attribute| attribute.key == "process.command_args")
        };
        assert_eq!(
            has_args(&span.attributes),
            !matches!(compression, TransportCompression::Gzip)
        );
        assert_eq!(
            has_args(&record.attributes),
            !matches!(compression, TransportCompression::Gzip)
        );
        assert!(!format!("{record:?}").contains("private failure detail"));
    }
}

#[cfg(feature = "reqwest-middleware")]
#[tokio::test]
async fn middleware_builtin_fields_survive_default_filter() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut trace = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let split = loop {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8_lossy(&data[..split]);
            let is_trace = headers.starts_with("POST /v1/traces ");
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            while data.len() < split + length {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
            }
            if is_trace {
                trace = data[split..split + length].to_vec();
            }
            let response = if is_trace {
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
            };
            stream.write_all(response).await.unwrap();
        }
        trace
    });
    let config = Config::from_env("test-cli")
        .with_endpoint(Endpoint::new(
            Url::parse(&format!("http://{address}/v1/traces")).unwrap(),
        ))
        .with_telemetry_enabled(true);
    let session = CommandSession::start(config);
    session
        .in_context(async {
            if let Some(mut custom) =
                cli_otel::start_child_span("custom", cli_otel::SpanKind::Client, || {
                    vec![cli_otel::KeyValue::new("server.address", "custom-secret")]
                })
            {
                cli_otel::Span::end(&mut custom);
            }
            let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
                .with(cli_otel::HttpMiddleware::new(|_: &reqwest::Request| {
                    vec![
                        cli_otel::KeyValue::new("private.custom", "secret"),
                        cli_otel::KeyValue::new("server.address", "forged-secret"),
                    ]
                }))
                .build();
            let response = client
                .get(format!("http://{address}/request"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
            response.bytes().await.unwrap();
        })
        .await;
    session.finish(Outcome::completed(0)).await;
    let body = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let request = ExportTraceServiceRequest::decode(body.as_slice()).unwrap();
    let spans = &request.resource_spans[0].scope_spans[0].spans;
    let http = spans
        .iter()
        .find(|span| span.name == "GET")
        .expect("HTTP span");
    let keys: Vec<_> = http
        .attributes
        .iter()
        .map(|attribute| attribute.key.as_str())
        .collect();
    for key in [
        "http.request.method",
        "http.response.status_code",
        "server.address",
        "server.port",
        "error.type",
    ] {
        assert!(keys.contains(&key), "missing {key}");
    }
    assert!(!format!("{http:?}").contains("secret"));
    let custom = spans
        .iter()
        .find(|span| span.name == "custom")
        .expect("custom span");
    assert!(!format!("{custom:?}").contains("custom-secret"));
}
