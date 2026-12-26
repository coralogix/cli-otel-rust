// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Exports whose result depends on environment variables that libraries read by themselves. Each
//! one runs in a process of its own, with only the variables of its test.

#![cfg(feature = "background-export")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use cli_otel::{
    export_background, record_attribute, CommandSession, Config, Endpoint, KeyValue, Outcome,
};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message;

struct Request {
    target: String,
    gzip: bool,
    body: Vec<u8>,
}

impl Request {
    fn command_span(&self) -> Span {
        let mut body = Vec::new();
        if self.gzip {
            flate2::read::GzDecoder::new(self.body.as_slice())
                .read_to_end(&mut body)
                .unwrap();
        } else {
            body.clone_from(&self.body);
        }
        let mut traces = ExportTraceServiceRequest::decode(body.as_slice()).unwrap();
        traces.resource_spans[0].scope_spans[0].spans.remove(0)
    }
}

/// Accepts requests until the test ends.
fn start_collector() -> (String, mpsc::Receiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let mut head = Vec::new();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() {
                    break;
                }
                head.push(line.trim().to_ascii_lowercase());
            }
            let header = |name: &str| head.iter().find_map(|line| line.strip_prefix(name));
            let length = header("content-length:").map_or(0, |v| v.trim().parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let request = Request {
                target: head[0].split(' ').nth(1).unwrap().to_owned(),
                gzip: header("content-encoding:").is_some_and(|value| value.trim() == "gzip"),
                body,
            };
            let _ = stream
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            if sender.send(request).is_err() {
                break;
            }
        }
    });
    (url, receiver)
}

/// Exports one command, in the process that `export` starts.
#[tokio::test]
async fn export_child() {
    let Ok(mode) = std::env::var("CLI_OTEL_TEST_MODE") else {
        return;
    };
    let config = || {
        let config = Config::from_env("test-cli").with_telemetry_enabled(true);
        match std::env::var("CLI_OTEL_TEST_URL") {
            Ok(url) => config.with_endpoint(Endpoint::new(url.parse().unwrap())),
            Err(_) => config,
        }
    };
    let config = config();
    let session = CommandSession::start(config.clone());
    session
        .in_context(async {
            record_attribute(KeyValue::new("cli.agent.name", "first"));
            record_attribute(KeyValue::new("cli.agent.name", "last"));
        })
        .await;
    if mode == "background" {
        let payload = session.prepare_background(Outcome::completed(0)).await;
        export_background(config, &payload.unwrap()).await;
    } else {
        session.finish(Outcome::completed(0)).await;
    }
}

fn export(mode: &str, environment: &[(&str, &str)]) -> String {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["export_child", "--exact", "--nocapture"])
        .env_clear()
        .envs(std::env::var_os("SYSTEMROOT").map(|root| ("SYSTEMROOT", root)))
        .env("CLI_OTEL_TEST_MODE", mode)
        .envs(environment.iter().copied())
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

fn received(requests: &mpsc::Receiver<Request>) -> Request {
    requests.recv_timeout(Duration::from_secs(10)).unwrap()
}

fn values<'a>(span: &'a Span, key: &str) -> Vec<&'a Value> {
    span.attributes
        .iter()
        .filter(|attribute| attribute.key == key)
        .filter_map(|attribute| attribute.value.as_ref()?.value.as_ref())
        .collect()
}

#[test]
fn loopback_destinations_never_use_a_proxy() {
    let (collector, requests) = start_collector();
    let (proxy, proxied) = start_collector();
    export(
        "finish",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", &collector),
            ("HTTP_PROXY", &proxy),
            ("http_proxy", &proxy),
            ("ALL_PROXY", &proxy),
        ],
    );
    assert_eq!(received(&requests).target, "/v1/traces");
    assert!(proxied.try_recv().is_err());
}

#[test]
fn the_body_has_the_compression_of_its_endpoint() {
    let (collector, requests) = start_collector();
    let traces = format!("{collector}/v1/traces");
    const COMPRESSION: &str = "OTEL_EXPORTER_OTLP_COMPRESSION";
    const ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
    for mode in ["finish", "background"] {
        for (environment, gzip) in [
            (vec![(ENDPOINT, collector.as_str())], false),
            (vec![(ENDPOINT, &collector), (COMPRESSION, "none")], false),
            (vec![(ENDPOINT, &collector), (COMPRESSION, "gzip")], true),
            // An endpoint in code has a compression of its own.
            (
                vec![("CLI_OTEL_TEST_URL", &traces), (COMPRESSION, "gzip")],
                false,
            ),
        ] {
            export(mode, &environment);
            let request = received(&requests);
            assert_eq!(request.gzip, gzip, "{mode} {environment:?}");
            assert_eq!(request.command_span().name, "test-cli");
        }
    }
}

#[test]
fn limits_of_the_sdk_do_not_remove_fields() {
    let (collector, requests) = start_collector();
    export(
        "finish",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", &collector),
            ("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "1"),
        ],
    );
    let span = received(&requests).command_span();
    assert_eq!(values(&span, "process.exit.code"), [&Value::IntValue(0)]);
}

#[test]
fn each_key_is_sent_once_with_its_last_value() {
    let (collector, requests) = start_collector();
    export(
        "finish",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", &collector),
            ("CURSOR_AGENT", "1"), // The library sets the same key.
        ],
    );
    let span = received(&requests).command_span();
    let last = Value::StringValue("last".to_owned());
    assert_eq!(values(&span, "cli.agent.name"), [&last]);
}

#[test]
fn debug_output_reports_status_only() {
    let (collector, requests) = start_collector();
    let debug = export(
        "finish",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", &collector),
            ("CLI_OTEL_DEBUG_EXPORT", "1"),
        ],
    );
    assert_eq!(received(&requests).target, "/v1/traces");
    assert!(debug.contains("200"));
    assert!(!debug.contains(&collector));
}

#[test]
fn https_loopback_connects_directly() {
    let collector = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", collector.local_addr().unwrap());
    let (proxy, proxied) = start_collector();
    export(
        "finish",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", &url),
            ("HTTPS_PROXY", &proxy),
        ],
    );
    assert!(proxied.try_recv().is_err());
    collector.set_nonblocking(true).unwrap();
    assert!(collector.accept().is_ok());
}
