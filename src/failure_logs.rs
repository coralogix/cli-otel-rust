// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Derive a correlated OTLP failure log from an exported command span batch.

use std::collections::HashSet;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value::Value, AnyValue, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::trace::v1::{span::SpanKind, status::StatusCode, Span};
use prost::Message;
use reqwest::Url;

use crate::{
    gunzip, gzip, sanitize_flag, sanitize_label, TransportCompression, CLI_TERMINATION_REASON,
    ERROR_TYPE, MAX_BODY_BYTES, MAX_COMMAND_ARGS, MAX_COMMAND_DEPTH, PROCESS_COMMAND_ARGS,
    PROCESS_EXECUTABLE_NAME, PROCESS_EXIT_CODE, PROCESS_PID,
};

/// Decode the trace payload and encode the matching log in the same transport format.
pub(crate) fn encode_failure_logs_for_transport(
    payload: &[u8],
    compression: TransportCompression,
) -> Option<Vec<u8>> {
    match compression {
        TransportCompression::None => encode_command_failure_logs(payload),
        TransportCompression::Gzip => {
            let logs = encode_command_failure_logs(&gunzip(payload).ok()?)?;
            let compressed = gzip(&logs).ok()?;
            (compressed.len() <= MAX_BODY_BYTES).then_some(compressed)
        }
    }
}

/// Resolve the standard OTLP logs sibling on the same origin.
pub fn command_failure_logs_endpoint(traces: &Url) -> Option<Url> {
    if !matches!(traces.scheme(), "http" | "https")
        || traces.host().is_none()
        || !traces.username().is_empty()
        || traces.password().is_some()
        || traces.path() != "/v1/traces"
        || traces.query().is_some()
        || traces.fragment().is_some()
    {
        return None;
    }
    let mut logs = traces.clone();
    logs.set_path("/v1/logs");
    Some(logs)
}

/// Derive failure records from a `cli-otel` trace batch.
///
/// Returns `None` for an invalid batch or one without a finalized failure.
pub fn encode_command_failure_logs(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_BODY_BYTES {
        return None;
    }
    let request = ExportTraceServiceRequest::decode(payload).ok()?;
    let span_ids: HashSet<_> = request
        .resource_spans
        .iter()
        .flat_map(|resource| &resource.scope_spans)
        .flat_map(|scope| &scope.spans)
        .map(|span| (span.trace_id.as_slice(), span.span_id.as_slice()))
        .collect();
    let mut logs = ExportLogsServiceRequest::default();
    for resource in &request.resource_spans {
        let mut scope_logs = Vec::new();
        for scope in &resource.scope_spans {
            if scope
                .scope
                .as_ref()
                .is_none_or(|scope| scope.name != "cli-otel")
            {
                continue;
            }
            let log_records: Vec<_> = scope
                .spans
                .iter()
                .filter(|span| {
                    // An incoming parent may not be in this batch. A local child
                    // of the command is never the invocation itself.
                    !span_ids.contains(&(span.trace_id.as_slice(), span.parent_span_id.as_slice()))
                })
                .filter_map(failure_record)
                .collect();
            if !log_records.is_empty() {
                scope_logs.push(ScopeLogs {
                    scope: scope.scope.clone(),
                    schema_url: scope.schema_url.clone(),
                    log_records,
                });
            }
        }
        if !scope_logs.is_empty() {
            logs.resource_logs.push(ResourceLogs {
                resource: resource.resource.clone(),
                schema_url: resource.schema_url.clone(),
                scope_logs,
            });
        }
    }
    (!logs.resource_logs.is_empty() && logs.encoded_len() <= MAX_BODY_BYTES)
        .then(|| logs.encode_to_vec())
}

fn failure_record(span: &Span) -> Option<LogRecord> {
    if span.kind != SpanKind::Internal as i32
        || span
            .status
            .as_ref()
            .is_none_or(|status| status.code != StatusCode::Error as i32)
    {
        return None;
    }

    let (executable, Value::StringValue(name)) = field(span, PROCESS_EXECUTABLE_NAME)? else {
        return None;
    };
    let (_, Value::IntValue(pid)) = field(span, PROCESS_PID)? else {
        return None;
    };
    let (exit, Value::IntValue(code)) = field(span, PROCESS_EXIT_CODE)? else {
        return None;
    };
    let (termination, Value::StringValue(reason)) = field(span, CLI_TERMINATION_REASON)? else {
        return None;
    };
    let (error, Value::StringValue(category)) = field(span, ERROR_TYPE)? else {
        return None;
    };
    if sanitize_label(name).is_none()
        || *pid <= 0
        || u32::try_from(*pid).is_err()
        || *code == 0
        || i32::try_from(*code).is_err()
        || !matches!(
            reason.as_str(),
            "completed" | "cancelled" | "timeout" | "signal"
        )
        || sanitize_label(category).is_none()
    {
        return None;
    }

    let mut attributes = vec![
        executable.clone(),
        exit.clone(),
        termination.clone(),
        error.clone(),
    ];
    if span
        .attributes
        .iter()
        .any(|attribute| attribute.key == PROCESS_COMMAND_ARGS)
    {
        attributes.push(command_arguments(span, name)?);
    }
    Some(LogRecord {
        time_unix_nano: span.end_time_unix_nano,
        severity_number: SeverityNumber::Error as i32,
        severity_text: "ERROR".into(),
        body: Some(AnyValue {
            value: Some(Value::StringValue("CLI command failed".into())),
        }),
        attributes,
        flags: span.flags & 0xff,
        trace_id: span.trace_id.clone(),
        span_id: span.span_id.clone(),
        ..LogRecord::default()
    })
}

fn command_arguments(span: &Span, executable: &str) -> Option<KeyValue> {
    // The span name is `<executable> <subcommand>... <flag>...`: bound the subcommand
    // depth and the total separately, so flags do not count toward the depth.
    let command: Vec<_> = span.name.split(' ').collect();
    let depth = command
        .iter()
        .skip(1)
        .take_while(|token| !token.starts_with('-'))
        .count();
    let (path, name_flags) = command.split_at(1 + depth);
    if command.first().copied() != Some(executable)
        || depth > MAX_COMMAND_DEPTH
        || !path.iter().all(|token| sanitize_label(token).is_some())
        || !name_flags
            .iter()
            .all(|token| sanitize_flag(token).is_some())
    {
        return None;
    }

    let (attribute, value) = field(span, PROCESS_COMMAND_ARGS)?;
    let Value::ArrayValue(args) = value else {
        return None;
    };
    if args.values.len() > MAX_COMMAND_ARGS {
        return None;
    }
    let flags = args.values.get(command.len()..)?;
    let prefix_matches = args.values.iter().zip(&command).all(
        |(arg, token)| matches!(&arg.value, Some(Value::StringValue(value)) if value == *token),
    );
    (prefix_matches && flags.iter().all(is_flag)).then(|| attribute.clone())
}

fn is_flag(arg: &AnyValue) -> bool {
    matches!(&arg.value, Some(Value::StringValue(value)) if sanitize_flag(value).is_some())
}

fn field<'a>(span: &'a Span, key: &str) -> Option<(&'a KeyValue, &'a Value)> {
    let attribute = span
        .attributes
        .iter()
        .find(|attribute| attribute.key == key)?;
    Some((attribute, attribute.value.as_ref()?.value.as_ref()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::common::v1::{ArrayValue, InstrumentationScope};
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Status};

    fn attribute(key: &str, value: Value) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: Some(AnyValue { value: Some(value) }),
            ..KeyValue::default()
        }
    }

    fn failed_span() -> Span {
        Span {
            trace_id: vec![1; 16],
            span_id: vec![2; 8],
            parent_span_id: vec![3; 8],
            name: "tool check".into(),
            kind: SpanKind::Internal as i32,
            start_time_unix_nano: 10,
            end_time_unix_nano: 20,
            attributes: vec![
                attribute(PROCESS_EXECUTABLE_NAME, Value::StringValue("tool".into())),
                attribute(PROCESS_PID, Value::IntValue(10)),
                attribute(PROCESS_EXIT_CODE, Value::IntValue(1)),
                attribute(
                    CLI_TERMINATION_REASON,
                    Value::StringValue("completed".into()),
                ),
                attribute(ERROR_TYPE, Value::StringValue("test_error".into())),
                attribute(
                    PROCESS_COMMAND_ARGS,
                    Value::ArrayValue(ArrayValue {
                        values: vec![
                            AnyValue {
                                value: Some(Value::StringValue("tool".into())),
                            },
                            AnyValue {
                                value: Some(Value::StringValue("check".into())),
                            },
                        ],
                    }),
                ),
            ],
            status: Some(Status {
                code: StatusCode::Error as i32,
                message: String::new(),
            }),
            ..Span::default()
        }
    }

    fn batch(spans: Vec<Span>) -> Vec<u8> {
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "cli-otel".into(),
                        ..InstrumentationScope::default()
                    }),
                    spans,
                    ..ScopeSpans::default()
                }],
                ..ResourceSpans::default()
            }],
        }
        .encode_to_vec()
    }

    #[test]
    fn selects_only_finalized_failed_command_spans() {
        let root = failed_span();
        let mut child = root.clone();
        child.span_id = vec![4; 8];
        child.parent_span_id = root.span_id.clone();
        let mut http = child.clone();
        http.span_id = vec![5; 8];
        http.kind = SpanKind::Client as i32;
        let logs =
            encode_command_failure_logs(&batch(vec![root.clone(), child.clone(), http.clone()]))
                .unwrap();
        let logs = ExportLogsServiceRequest::decode(logs.as_slice()).unwrap();
        let records = &logs.resource_logs[0].scope_logs[0].log_records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].span_id, root.span_id);

        let mut successful = root.clone();
        successful.attributes[2] = attribute(PROCESS_EXIT_CODE, Value::IntValue(0));
        successful.status = None;
        assert!(encode_command_failure_logs(&batch(vec![successful, child, http])).is_none());
    }

    /// Number of failure-log records for a failed span named and argued by `tokens`.
    fn failure_records(tokens: &[String]) -> usize {
        let mut span = failed_span();
        span.name = tokens.join(" ");
        let args = tokens
            .iter()
            .map(|token| AnyValue {
                value: Some(Value::StringValue(token.clone())),
            })
            .collect();
        span.attributes
            .retain(|attribute| attribute.key != PROCESS_COMMAND_ARGS);
        span.attributes.push(attribute(
            PROCESS_COMMAND_ARGS,
            Value::ArrayValue(ArrayValue { values: args }),
        ));
        encode_command_failure_logs(&batch(vec![span])).map_or(0, |logs| {
            ExportLogsServiceRequest::decode(logs.as_slice())
                .unwrap()
                .resource_logs[0]
                .scope_logs[0]
                .log_records
                .len()
        })
    }

    fn command(path: usize, flags: usize) -> Vec<String> {
        std::iter::once("tool".to_owned())
            .chain((0..path).map(|i| format!("sub{i}")))
            .chain((0..flags).map(|i| format!("--flag{i}")))
            .collect()
    }

    #[test]
    fn failure_log_bounds_depth_and_arguments_separately() {
        // Flags do not count toward the subcommand depth.
        assert_eq!(failure_records(&command(1, 8)), 1);
        assert_eq!(failure_records(&command(MAX_COMMAND_DEPTH, 0)), 1);
        assert_eq!(failure_records(&command(MAX_COMMAND_DEPTH + 1, 0)), 0);
        // The exported argument array is bounded, flags included.
        assert_eq!(failure_records(&command(1, MAX_COMMAND_ARGS - 2)), 1);
        assert_eq!(failure_records(&command(1, MAX_COMMAND_ARGS - 1)), 0);
        // Everything after the first flag must be a flag.
        let mut mixed = command(1, 1);
        mixed.push("value".to_owned());
        assert_eq!(failure_records(&mixed), 0);
    }

    #[test]
    fn failure_log_does_not_recreate_filtered_command_arguments() {
        let mut span = failed_span();
        span.attributes
            .retain(|attribute| attribute.key != PROCESS_COMMAND_ARGS);
        let logs = encode_command_failure_logs(&batch(vec![span])).expect("failure log");
        let logs = ExportLogsServiceRequest::decode(logs.as_slice()).unwrap();
        let record = &logs.resource_logs[0].scope_logs[0].log_records[0];
        assert!(!record
            .attributes
            .iter()
            .any(|attribute| attribute.key == PROCESS_COMMAND_ARGS));
    }

    #[test]
    fn maps_only_standard_trace_urls_to_the_same_origin() {
        let traces = "https://collector.example.com:4318/v1/traces"
            .parse()
            .unwrap();
        assert_eq!(
            command_failure_logs_endpoint(&traces).unwrap().as_str(),
            "https://collector.example.com:4318/v1/logs"
        );
        for traces in [
            "https://collector.example.com/v1/traces/",
            "https://collector.example.com/v1/traces?private=true",
            "https://collector.example.com/collector/v1/traces",
        ] {
            assert!(command_failure_logs_endpoint(&traces.parse().unwrap()).is_none());
        }
    }
}
