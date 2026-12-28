# cli-otel

`cli-otel` is a standalone Rust crate that can emit one OpenTelemetry execution
span per CLI invocation. It provides generic CLI and host attributes; applications
own any vendor-specific attributes, headers, consent policy, and data allowlists.
Telemetry is opt-in: it is disabled unless the caller enables it or the user sets
`<CLI>_TELEMETRY=1`.

Callers may provide a stable random installation ID and a bounded install method using
`with_installation_id` and `with_installation_method`. The caller owns persistence and
privacy; both values pass through the resource allowlist and are shared by spans and logs.

When a caller supplies an installation ID, recognized Claude Code sessions and Codex
threads may add `cli.agent.session.id` to command spans. The field is a SHA-256 hash scoped
to that installation; raw session IDs are never exported. It is a pseudonymous correlation
identifier, not anonymous data, and follows the same opt-out and attribute filtering rules.

With the optional `coralogix` feature, `Config::with_coralogix_application(app, subsystem)`
adds the Coralogix routing attributes and headers. Each command starts a new root trace;
`TRACEPARENT` and `TRACESTATE` from the environment are ignored.

With the optional `command-failure-logs` feature, `Config::with_command_failure_logs(true)`
also exports a generic failure log correlated with a failed command span. It uses the same
consent and timeout, supports uncompressed and gzip OTLP, and requires the trace endpoint's
path to be exactly `/v1/traces`; the log is sent to `/v1/logs` on the same origin. It contains
safe command names and flag names, not argument values or the original error message.

Applications can explicitly allow bounded command-span extension values using
`Config::with_bounded_command_attribute("app.field", &["value"])` before recording
them with `record_attribute`. Values may be strings or arrays of allowed strings;
custom allowlists can further restrict these fields. Shared keys `CLI_AUTH_METHOD` and
`CLI_CREDENTIAL_STORAGE` are available for applications to register explicitly.

Applications can register a boolean command field with
`with_bounded_command_boolean`, and fixed, attribute-free product events with
`with_command_events`. Emit registered events with `record_command_event`. Events and
booleans remain subject to the caller's allowlist; event names are checked using the
`cli.event` key. Unknown event names are dropped.

Applications can record verified numeric customer IDs with `record_account_ids` and
SHA-256 pseudonymous user IDs with `record_user_ids` on the current command span. Explicit
account/user pairs can be recorded with `record_account_user_ids` to avoid inferring
relationships across profiles. Pairs are exported only when both identifiers are also
recorded and allowed, regardless of call order. The fields are arrays limited to 32 values
and remain subject to the caller's allowlist. The caller
is responsible for establishing that identifiers refer to the credentials in use and
for applying its privacy policy; pseudonymous user IDs are not anonymous.

Applications can register fixed error categories using `Config::with_error_categories` and
supply one through `Outcome.error_type`. Undeclared categories become `error`;
`argument_parse` and `error` are always allowed. Never use error messages as categories.

For applications that manage parsing and dispatch themselves, `CommandSession::start(config)`
starts a session, `session.parse(command)` parses arguments, `session.in_context(future)` runs
the command with its trace context, and `session.finish(outcome).await` ends and exports the
span. Call `finish` for successful commands, errors, and parse failures before exiting.

It is designed for short-lived commands and keeps telemetry best-effort:
- no retries
- no detached sender
- no disk spool
- no command behavior changes on export failures

## High-level clap entrypoint

With the default `clap` feature:

```rust
use clap::{Command, CommandFactory};
use cli_otel::{Config, run};

#[derive(clap::Parser)]
#[command(name = "mycli")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Subcommand)]
enum Commands {
    Hello,
}

#[tokio::main]
async fn main() {
    let config = Config::from_env("mycli").with_service_version(env!("CARGO_PKG_VERSION"));
    let result = run(Cli::command(), config, |matches| async move {
        let _ = matches;
        Ok::<i32, std::io::Error>(0)
    })
    .await;

    match result {
        Ok(code) => std::process::exit(code),
        Err(cli_otel::RunError::Parse(error)) => error.exit(),
        Err(cli_otel::RunError::Dispatch(_)) => std::process::exit(1),
    }
}
```

## Privacy model

- No argv values, query text, credentials or profile names are captured. Account and
  pseudonymous user IDs are included only when the application explicitly records them.
- Command metadata uses declared executable/subcommand names and declared flags only.
- Successful parses expose the command path in `cli.command` and canonical flag names
  in `cli.flags`; help exits use a normalized `--help` marker. Argument values are excluded. `process.interactive` reflects whether
  stdin is a terminal.
- Application attributes and resource attributes pass through a field allowlist hook.
- Required process fields are always emitted and cannot be overridden by application attributes.

Scope: these guarantees cover the library's automatic command instrumentation. The
allowlist hook filters attributes (it sees each attribute's scope, key and value). Span names, event names and status
descriptions that an application supplies are exported as provided; the application is
responsible for keeping argument values, error text and other sensitive content out of
them. With the
`reqwest-middleware` feature, HTTP client spans record the request host and explicit port
by default.

The `cli_otel::VERSION` constant exposes the library's package version for integrations
that need to identify the exporter. It is separate from the calling CLI's service version.

With the `coralogix` feature, `with_coralogix_application` also adds the ingress
headers `cx-integration-agent: cx-cli-otel-rust`, `cx-integration-agent-version`
(the library version prefixed with `v`), and `cx-source-integration-type: cx-cli`.
These headers accompany both spans and failure logs. Call `with_endpoint_headers`
before this helper, since it replaces the configured header map.

## Consent

- `Config::from_env` reads `DO_NOT_TRACK` and `<CLI>_TELEMETRY`.
- Telemetry is disabled by default. `<CLI>_TELEMETRY=1` explicitly enables it;
  `<CLI>_TELEMETRY=0` and `DO_NOT_TRACK=1` disable it.
- Applications may explicitly enable telemetry in code with
  `Config::with_telemetry_enabled(true)`. Explicit environment opt-out always wins.
- A consent callback can apply app-specific policy and is rechecked before export and
  again inside transport.

## OTLP exporter configuration

`cli-otel` uses the official `opentelemetry_otlp::SpanExporter` for span encoding and
protocol behavior. It supports OTLP/HTTP protobuf with these environment variables:

- `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (exact trace URL), or
  `OTEL_EXPORTER_OTLP_ENDPOINT` (base URL; `v1/traces` is appended). No endpoint means
  telemetry is not exported.
- `OTEL_EXPORTER_OTLP_TRACES_HEADERS` and `OTEL_EXPORTER_OTLP_HEADERS` for request
  headers, using comma-separated `key=value` pairs. Values may be percent-encoded.
- `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT` and `OTEL_EXPORTER_OTLP_TIMEOUT` for a timeout
  in milliseconds. The default is one second for short-lived CLI commands. An explicit
  `.with_timeout(...)` setting overrides the environment.
- `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` and `OTEL_EXPORTER_OTLP_PROTOCOL`; only
  `http/protobuf` is supported.
- `OTEL_EXPORTER_OTLP_TRACES_COMPRESSION` and `OTEL_EXPORTER_OTLP_COMPRESSION`; supported
  values are `gzip` and `none`.
- `OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE` and `OTEL_EXPORTER_OTLP_CERTIFICATE` for a
  custom trusted CA file.
- `OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE` / `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`
  together with `OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY` / `OTEL_EXPORTER_OTLP_CLIENT_KEY`
  for mutual TLS. The certificate and key must both be set.

Signal-specific settings take precedence over general OTLP settings. The CLI-prefixed
`<CLI>_OTLP_ENDPOINT`, `<CLI>_OTLP_API_KEY`, and `<CLI>_OTLP_TIMEOUT` settings remain
available as fallbacks. The CLI-specific API key is attached only to a CLI-specific endpoint,
never to an endpoint selected from generic OTEL settings. `<CLI>_VERSION` is used only when the application does not call
`.with_service_version(...)`. The neutral fallback service version is `unknown`; the
library package version is never reported as the application's version. Remote endpoints
must use HTTPS. HTTP is accepted only for loopback hosts; credential headers are removed
from loopback HTTP requests, and they never use a proxy.

Applications that own a dedicated destination can use
`Config::from_cli_env("mycli", Some((url, public_ingestion_key)))` to ignore generic OTEL
transport settings. The optional default pair can come from build-time configuration; its
key is extractable from the binary and must be restricted accordingly. A runtime
`MYCLI_OTLP_ENDPOINT` overrides the default but never inherits its key; an optional
`MYCLI_OTLP_API_KEY` must be supplied separately. Telemetry remains opt-in, and existing
consent opt-outs still apply, including `OTEL_SDK_DISABLED=true` and an
`OTEL_TRACES_EXPORTER` value other than `otlp`. Use `None` when no default destination is available.

The transport boundary sends only configured headers and protocol-required headers. It
does not let the OTLP exporter merge ambient environment headers into the request after
the endpoint's HTTPS policy has been checked.
Applications can add product-specific headers through
`Config::with_endpoint_headers(...)`; the same HTTPS rules still apply after those headers
are added.

With the `background-export` feature, `CommandSession::prepare_background` finalizes
and filters spans into bounded OTLP bytes without making a network request. An application
may pass those bytes over a private process handoff and call `export_background` with a
reconstructed configuration in the sender. The handoff is the application's responsibility;
the library does not start a process. Dynamic consent callbacks and endpoint providers cannot
cross this boundary, so background preparation refuses them. The sender must recheck consent
and configure its own export timeout. Delivery is best effort.

No process environment variables are mutated and no global OpenTelemetry provider is set.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
