// Copyright 2026 Coralogix Ltd.
// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Debug;
use std::future::Future;
use std::io::{IsTerminal, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use opentelemetry::trace::{FutureExt, SpanId, TraceContextExt, Tracer, TracerProvider};
pub use opentelemetry::trace::{Span, SpanKind, Status};
pub use opentelemetry::{Array, KeyValue, Value};
use opentelemetry::{Context, InstrumentationScope};
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{
    Sampler, SdkTracerProvider, SpanData, SpanExporter as _, SpanLimits, SpanProcessor,
};
use opentelemetry_sdk::Resource;
use percent_encoding::percent_decode_str;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE,
};
use reqwest::Url;
use sha2::{Digest, Sha256};

#[cfg(feature = "command-failure-logs")]
mod failure_logs;
#[cfg(feature = "command-failure-logs")]
pub use failure_logs::{command_failure_logs_endpoint, encode_command_failure_logs};

#[cfg(feature = "reqwest-middleware")]
mod http_middleware;
#[cfg(feature = "reqwest-middleware")]
pub use http_middleware::HttpMiddleware;

pub use opentelemetry_semantic_conventions::attribute::{
    ERROR_TYPE, HOST_ARCH, OS_TYPE, OS_VERSION, PROCESS_COMMAND_ARGS, PROCESS_EXECUTABLE_NAME,
    PROCESS_EXIT_CODE, PROCESS_INTERACTIVE, PROCESS_PID, SERVICE_NAME, SERVICE_VERSION,
};

/// Version of the cli-otel library used by the current build.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_SERVICE_VERSION: &str = "unknown";
const MAX_COMMAND_DEPTH: usize = 8;
const MAX_COMMAND_ARGS: usize = 32;
const MAX_ARRAY_ITEMS: usize = 32;
const MAX_ATTRS: usize = 64;
const MAX_SPANS: usize = 256;
const MAX_KEY_BYTES: usize = 64;
const MAX_VALUE_BYTES: usize = 256;
const MAX_BODY_BYTES: usize = 512 * 1024;
/// Generic CLI attribute for the process termination category.
pub const CLI_TERMINATION_REASON: &str = "cli.termination.reason";
/// Generic CLI attribute for the detected CI provider.
pub const CLI_CI_PROVIDER: &str = "cli.ci.provider";
/// Generic CLI attribute for the detected AI coding agent.
pub const CLI_AGENT_NAME: &str = "cli.agent.name";
/// Installation-scoped pseudonymous agent conversation identifier.
pub const CLI_AGENT_SESSION_ID: &str = "cli.agent.session.id";
/// Current OpenTelemetry GenAI attribute for a detected agent identity.
pub const GEN_AI_AGENT_ID: &str = "gen_ai.agent.id";
/// Caller-provided random identifier, stable for one CLI installation.
pub const APP_INSTALLATION_ID: &str = "app.installation.id";
/// Caller-provided bounded label identifying how the CLI was installed.
pub const CLI_INSTALLATION_METHOD: &str = "cli.installation.method";
/// Authentication method used by a CLI invocation, when supplied by the caller.
pub const CLI_AUTH_METHOD: &str = "cli.auth.method";
/// Credential storage used by a CLI invocation, when supplied by the caller.
pub const CLI_CREDENTIAL_STORAGE: &str = "cli.credential.storage";
/// Customer account identifiers associated with this command.
pub const CLI_ACCOUNT_ID: &str = "cli.account.id";
/// Pseudonymous user identifiers associated with this command.
pub const CLI_USER_ID: &str = "cli.user.id";
/// Explicit account/user associations for multi-profile command spans.
pub const CLI_ACCOUNT_USER_ID: &str = "cli.account_user.id";
/// Canonical subcommand path, excluding the executable and argument values.
pub const CLI_COMMAND: &str = "cli.command";
/// Canonical flag names, excluding argument values.
pub const CLI_FLAGS: &str = "cli.flags";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldScope {
    Resource,
    Command,
    Extension,
}

pub type FieldAllowlist = Arc<dyn Fn(FieldScope, String, Value) -> bool + Send + Sync>;
pub type ConsentCallback = Arc<dyn Fn(ConsentContext) -> bool + Send + Sync>;
pub type EndpointProvider = Arc<dyn Fn() -> Option<Endpoint> + Send + Sync>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentSource {
    ExplicitOptIn,
    ExplicitOptOut,
    ImplicitDefault,
    MalformedEnvironment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentContext {
    pub source: ConsentSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportCompression {
    None,
    Gzip,
}

#[derive(Clone)]
pub struct Endpoint {
    pub url: Url,
    pub headers: HeaderMap,
    pub compression: TransportCompression,
}

impl Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("scheme", &self.url.scheme())
            .field("compression", &self.compression)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    pub fn new(url: Url) -> Self {
        Self {
            url,
            headers: HeaderMap::new(),
            compression: TransportCompression::None,
        }
    }
}

#[derive(Clone, Default)]
struct TlsSettings {
    root_certificate: Option<Vec<u8>>,
    client_identity: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Config {
    executable_name: String,
    service_version: String,
    timeout: Duration,
    env_consent: ConsentSource,
    endpoint: Option<Endpoint>,
    tls_settings: TlsSettings,
    tls_settings_valid: bool,
    endpoint_headers: HeaderMap,
    endpoint_provider: Option<EndpointProvider>,
    consent_callback: Option<ConsentCallback>,
    allowlist: Option<FieldAllowlist>,
    allowed_command_attributes: BTreeMap<String, BTreeSet<String>>,
    allowed_command_bools: BTreeSet<String>,
    allowed_command_events: BTreeSet<String>,
    allowed_error_categories: BTreeSet<String>,
    resource_attributes: Vec<KeyValue>,
    enabled_by_default: bool,
    #[cfg(feature = "command-failure-logs")]
    command_failure_logs: bool,
}

impl Config {
    pub fn from_env(cli_name: &str) -> Self {
        Self::from_values(cli_name, None, false, |name| env::var_os(name))
    }

    /// Read only CLI-specific OTLP transport settings, ignoring generic OTEL exporter settings.
    /// A runtime endpoint override never inherits the supplied default endpoint's key.
    /// The default key is embedded in the binary and must be treated as public.
    pub fn from_cli_env(cli_name: &str, default_endpoint: Option<(&str, &str)>) -> Self {
        Self::from_values(cli_name, default_endpoint, true, |name| env::var_os(name))
    }

    fn from_values(
        cli_name: &str,
        default_endpoint: Option<(&str, &str)>,
        scoped_only: bool,
        get: impl Fn(&str) -> Option<OsString>,
    ) -> Self {
        let upper = normalize_cli_env_prefix(cli_name);
        let env_consent = resolve_env_consent_from_values(&upper, &get);
        let tls_settings = if scoped_only {
            Ok(TlsSettings::default())
        } else {
            resolve_tls_settings_from_values(&get)
        };
        let (tls_settings, tls_settings_valid) =
            tls_settings.map_or_else(|()| (TlsSettings::default(), false), |tls| (tls, true));
        let endpoint = tls_settings_valid
            .then(|| {
                if scoped_only {
                    resolve_scoped_endpoint(&upper, default_endpoint, &get)
                } else {
                    resolve_endpoint_from_values(&upper, &get)
                }
            })
            .flatten();
        let timeout = if scoped_only {
            resolve_timeout_from_values(&upper, |name| {
                if name.starts_with("OTEL_") {
                    None
                } else {
                    get(name)
                }
            })
        } else {
            resolve_timeout_from_values(&upper, &get)
        }
        .unwrap_or(DEFAULT_TIMEOUT);
        Self {
            executable_name: cli_name.to_owned(),
            service_version: resolve_service_version(&upper, &get),
            timeout,
            env_consent,
            endpoint,
            tls_settings,
            tls_settings_valid,
            endpoint_headers: HeaderMap::new(),
            endpoint_provider: None,
            consent_callback: None,
            allowlist: None,
            allowed_command_attributes: BTreeMap::new(),
            allowed_command_bools: BTreeSet::new(),
            allowed_command_events: BTreeSet::new(),
            allowed_error_categories: BTreeSet::new(),
            resource_attributes: Vec::new(),
            enabled_by_default: false,
            #[cfg(feature = "command-failure-logs")]
            command_failure_logs: false,
        }
    }

    pub fn with_service_version(mut self, version: impl Into<String>) -> Self {
        self.service_version = version.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Add application-specific headers to the configured OTLP endpoint.
    ///
    /// Transport security checks run after these headers are added, so credentials are
    /// removed when the endpoint uses loopback HTTP and remote cleartext is rejected.
    pub fn with_endpoint_headers(mut self, headers: HeaderMap) -> Self {
        self.endpoint_headers = headers;
        self
    }

    pub fn with_endpoint_provider(mut self, provider: EndpointProvider) -> Self {
        self.endpoint_provider = Some(provider);
        self
    }

    pub fn with_consent_callback(mut self, callback: ConsentCallback) -> Self {
        self.consent_callback = Some(callback);
        self
    }

    pub fn with_allowlist(mut self, allowlist: FieldAllowlist) -> Self {
        self.allowlist = Some(allowlist);
        self
    }

    /// Allow a command-span string or string array only for the supplied bounded values.
    /// A configured allowlist may further restrict these values. The same key is
    /// not implicitly allowed on child spans, events, links, or resources.
    pub fn with_bounded_command_attribute(mut self, key: &str, values: &[&str]) -> Self {
        if let Some(key) = sanitize_key(key) {
            let values = values
                .iter()
                .filter_map(|value| sanitize_label(value))
                .collect();
            self.allowed_command_attributes.insert(key, values);
        }
        self
    }

    /// Allow a boolean command-span attribute; custom allowlists can still reject it.
    pub fn with_bounded_command_boolean(mut self, key: &str) -> Self {
        if let Some(key) = sanitize_key(key) {
            self.allowed_command_bools.insert(key);
        }
        self
    }

    /// Permit fixed, attribute-free product event names on the root command span.
    pub fn with_command_events(mut self, names: &[&str]) -> Self {
        self.allowed_command_events
            .extend(names.iter().filter_map(|name| sanitize_label(name)));
        self
    }

    /// Permit fixed error categories in command spans. Unknown values fall back to `error`.
    /// `error` and `argument_parse` are always permitted.
    pub fn with_error_categories(mut self, categories: &'static [&'static str]) -> Self {
        self.allowed_error_categories = categories
            .iter()
            .filter_map(|category| sanitize_label(category))
            .collect();
        self
    }

    pub fn with_resource_attributes(mut self, resource_attributes: Vec<KeyValue>) -> Self {
        self.resource_attributes = resource_attributes;
        self
    }

    /// Add a caller-owned random installation identifier to the resource.
    /// Callers must persist it and avoid supplying user-identifying values.
    pub fn with_installation_id(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        if let Some(value) = sanitize_label(&id) {
            self.resource_attributes
                .push(KeyValue::new(APP_INSTALLATION_ID, value));
        }
        self
    }

    /// Add a caller-supplied install method, such as `brew` or `unknown`.
    pub fn with_installation_method(mut self, method: impl Into<String>) -> Self {
        let method = method.into();
        if let Some(value) = sanitize_label(&method) {
            self.resource_attributes
                .push(KeyValue::new(CLI_INSTALLATION_METHOD, value));
        }
        self
    }

    /// Configure Coralogix ingress routing and integration identification.
    #[cfg(feature = "coralogix")]
    pub fn with_coralogix_application(mut self, app: &str, subsystem: &str) -> Self {
        self.endpoint_headers.insert(
            "cx-integration-agent",
            HeaderValue::from_static("cx-cli-otel-rust"),
        );
        self.endpoint_headers.insert(
            "cx-integration-agent-version",
            HeaderValue::from_static(concat!("v", env!("CARGO_PKG_VERSION"))),
        );
        self.endpoint_headers.insert(
            "cx-source-integration-type",
            HeaderValue::from_static("cx-cli"),
        );
        self.resource_attributes
            .push(KeyValue::new("cx.application.name", app.to_owned()));
        self.resource_attributes
            .push(KeyValue::new("cx.subsystem.name", subsystem.to_owned()));
        if let Ok(value) = HeaderValue::from_str(app) {
            self.endpoint_headers.insert("cx-application-name", value);
        }
        if let Ok(value) = HeaderValue::from_str(subsystem) {
            self.endpoint_headers.insert("cx-subsystem-name", value);
        }
        self
    }

    /// Whether a session can start with the currently configured consent and destination.
    /// Dynamic endpoint and consent providers may be checked again during export.
    pub fn is_enabled(&self) -> bool {
        preflight(self) && resolve_endpoint(self).is_some()
    }

    /// Enable telemetry when no `<CLI>_TELEMETRY` or `DO_NOT_TRACK` setting is present.
    ///
    /// Telemetry is disabled by default. Explicit environment opt-out always wins.
    pub fn with_telemetry_enabled(mut self, enabled: bool) -> Self {
        self.enabled_by_default = enabled;
        self
    }

    /// Export a correlated OTLP failure log when the traces URL has a `/v1/logs` sibling.
    #[cfg(feature = "command-failure-logs")]
    pub fn with_command_failure_logs(mut self, enabled: bool) -> Self {
        self.command_failure_logs = enabled;
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Termination {
    Completed,
    Cancelled,
    Timeout,
    Signal,
}

impl Termination {
    fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Signal => "signal",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub exit_code: i32,
    pub termination: Termination,
    pub error_type: Option<Cow<'static, str>>,
}

impl Outcome {
    pub fn completed(exit_code: i32) -> Self {
        Self {
            exit_code,
            termination: Termination::Completed,
            error_type: None,
        }
    }

    /// Classify a clap exit: help and version succeed; invalid input is an error.
    #[cfg(feature = "clap")]
    pub fn from_parse_error(error: &clap::Error) -> Self {
        let exit_code = error.exit_code();
        Self {
            exit_code,
            termination: Termination::Completed,
            error_type: (exit_code != 0).then_some(Cow::Borrowed("argument_parse")),
        }
    }
}

pub trait ClassifyOutcome {
    fn classify_outcome(&self) -> Outcome;
}

impl ClassifyOutcome for i32 {
    fn classify_outcome(&self) -> Outcome {
        Outcome::completed(*self)
    }
}

impl ClassifyOutcome for () {
    fn classify_outcome(&self) -> Outcome {
        Outcome::completed(0)
    }
}

impl<T, E> ClassifyOutcome for Result<T, E> {
    fn classify_outcome(&self) -> Outcome {
        if self.is_ok() {
            Outcome::completed(0)
        } else {
            Outcome {
                exit_code: 1,
                termination: Termination::Completed,
                error_type: Some(Cow::Borrowed("error")),
            }
        }
    }
}

#[derive(Debug)]
pub enum RunError<E> {
    #[cfg(feature = "clap")]
    Parse(clap::Error),
    Dispatch(E),
}

impl<E: std::fmt::Display> std::fmt::Display for RunError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "clap")]
            Self::Parse(error) => write!(f, "{error}"),
            Self::Dispatch(error) => write!(f, "{error}"),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for RunError<E> {}

#[cfg(feature = "clap")]
pub async fn run<F, Fut, R, E>(
    command: clap::Command,
    config: Config,
    dispatch: F,
) -> Result<R, RunError<E>>
where
    F: FnOnce(&clap::ArgMatches) -> Fut,
    Fut: Future<Output = Result<R, E>>,
    R: ClassifyOutcome,
{
    run_with_classifier(command, config, dispatch, classify_run_result).await
}

/// `Ok` values keep their own classification (for example `Ok(2)` is exit code 2).
#[cfg(feature = "clap")]
fn classify_run_result<R: ClassifyOutcome, E>(result: &Result<R, E>) -> Outcome {
    match result {
        Ok(value) => value.classify_outcome(),
        Err(_) => Outcome {
            exit_code: 1,
            termination: Termination::Completed,
            error_type: Some(Cow::Borrowed("error")),
        },
    }
}

#[cfg(feature = "clap")]
pub async fn run_with_classifier<F, Fut, R, E, C>(
    mut command: clap::Command,
    config: Config,
    dispatch: F,
    classify: C,
) -> Result<R, RunError<E>>
where
    F: FnOnce(&clap::ArgMatches) -> Fut,
    Fut: Future<Output = Result<R, E>>,
    C: FnOnce(&Result<R, E>) -> Outcome,
{
    let executable = sanitize_label(&config.executable_name).unwrap_or_else(|| "cli".to_owned());
    let preflight = preflight(&config);
    if !preflight {
        return parse_and_dispatch_without_telemetry(command, dispatch).await;
    }

    let session = TelemetrySession::new(&config, executable.clone());
    let Some(session) = session else {
        return parse_and_dispatch_without_telemetry(command, dispatch).await;
    };
    let parent = Context::new();
    let mut invocation_attributes = vec![
        KeyValue::new(PROCESS_EXECUTABLE_NAME, executable.clone()),
        KeyValue::new(PROCESS_PID, i64::from(std::process::id())),
        KeyValue::new(PROCESS_INTERACTIVE, std::io::stdin().is_terminal()),
    ];
    if let Some(provider) = detect_ci_provider(|name| env::var_os(name)) {
        invocation_attributes.push(KeyValue::new(CLI_CI_PROVIDER, provider));
    }
    invocation_attributes.extend(detected_agent_attributes(
        |name| env::var_os(name),
        &session.resource,
    ));
    let span = session
        .tracer
        .span_builder(executable.clone())
        .with_kind(SpanKind::Internal)
        .with_attributes(invocation_attributes)
        .start_with_context(&session.tracer, &parent);
    let context = parent.with_span(span).with_value(Arc::new(ActiveSpan {
        executable_name: executable.clone(),
        tracer: session.tracer.clone(),
        http_spans: session.http_spans.clone(),
        attributes: Mutex::new(Vec::new()),
        command_events: Mutex::new(BTreeSet::new()),
        command_args: Mutex::new(vec![executable.clone()]),
        command_fields: Mutex::new(None),
    }));
    // Make the span context current for sync hooks (parsing and building the dispatch
    // future). The guard is thread-local, so it is dropped before any await; the dispatch
    // future gets the context per poll through `with_context`.
    let context_guard = context.clone().attach();

    let args: Vec<OsString> = std::env::args_os().collect();
    let parse_outcome: Result<R, RunError<E>> =
        match parse_with_metadata(&mut command, &args, Some(&context)) {
            Ok(matches) => {
                let dispatch_future = dispatch(&matches);
                drop(context_guard);
                let result = dispatch_future.with_context(context.clone()).await;
                // The classifier is synchronous and may record attributes on the command.
                let outcome = {
                    let _classifier_guard = context.clone().attach();
                    classify(&result)
                };
                finalize_span(&context, &outcome, &config);
                result.map_err(RunError::Dispatch)
            }
            Err(error) => {
                drop(context_guard);
                let outcome = Outcome::from_parse_error(&error);
                finalize_span(&context, &outcome, &config);
                Err(RunError::Parse(error))
            }
        };
    let (resource, spans, http_spans) = session.finish();
    export_if_allowed(config, resource, spans, http_spans).await;

    parse_outcome
}

#[cfg(feature = "clap")]
async fn parse_and_dispatch_without_telemetry<F, Fut, R, E>(
    mut command: clap::Command,
    dispatch: F,
) -> Result<R, RunError<E>>
where
    F: FnOnce(&clap::ArgMatches) -> Fut,
    Fut: Future<Output = Result<R, E>>,
{
    let matches = command
        .try_get_matches_from_mut(std::env::args_os())
        .map_err(RunError::Parse)?;
    dispatch(&matches).await.map_err(RunError::Dispatch)
}

/// An explicitly finished command telemetry session.
pub struct CommandSession {
    config: Config,
    session: Option<TelemetrySession>,
    context: Option<Context>,
}

impl CommandSession {
    /// Start a session; disabled telemetry produces a no-op session.
    pub fn start(config: Config) -> Self {
        let executable =
            sanitize_label(&config.executable_name).unwrap_or_else(|| "cli".to_owned());
        let session = if preflight(&config) && resolve_endpoint(&config).is_some() {
            TelemetrySession::new(&config, executable.clone())
        } else {
            None
        };
        let context = session.as_ref().map(|session| {
            let parent = Context::new();
            let mut attributes = vec![
                KeyValue::new(PROCESS_EXECUTABLE_NAME, executable.clone()),
                KeyValue::new(PROCESS_PID, i64::from(std::process::id())),
                KeyValue::new(PROCESS_INTERACTIVE, std::io::stdin().is_terminal()),
            ];
            if let Some(provider) = detect_ci_provider(|name| env::var_os(name)) {
                attributes.push(KeyValue::new(CLI_CI_PROVIDER, provider));
            }
            attributes.extend(detected_agent_attributes(
                |name| env::var_os(name),
                &session.resource,
            ));
            let span = session
                .tracer
                .span_builder(executable.clone())
                .with_kind(SpanKind::Internal)
                .with_attributes(attributes)
                .start_with_context(&session.tracer, &parent);
            parent.with_span(span).with_value(Arc::new(ActiveSpan {
                executable_name: executable.clone(),
                tracer: session.tracer.clone(),
                http_spans: session.http_spans.clone(),
                attributes: Mutex::new(Vec::new()),
                command_events: Mutex::new(BTreeSet::new()),
                command_args: Mutex::new(vec![executable]),
                command_fields: Mutex::new(None),
            }))
        });
        Self {
            config,
            session,
            context,
        }
    }

    /// Parse a clap command, recording its safe command path and flags.
    #[cfg(feature = "clap")]
    pub fn parse(&self, command: clap::Command) -> Result<clap::ArgMatches, clap::Error> {
        self.parse_from(command, std::env::args_os())
    }

    /// Parse explicit arguments and record the safe command path and flags.
    #[cfg(feature = "clap")]
    pub fn parse_from<I, T>(
        &self,
        mut command: clap::Command,
        args: I,
    ) -> Result<clap::ArgMatches, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
        parse_with_metadata(&mut command, &args, self.context.as_ref())
    }

    /// Run a future with this command's trace context.
    pub async fn in_context<F: Future>(&self, future: F) -> F::Output {
        match &self.context {
            Some(context) => future.with_context(context.clone()).await,
            None => future.await,
        }
    }

    /// Finalize and encode filtered telemetry for a separate, best-effort sender.
    /// Dynamic consent callbacks and endpoint providers cannot cross a process boundary.
    #[cfg(feature = "background-export")]
    pub async fn prepare_background(mut self, outcome: Outcome) -> Option<Vec<u8>> {
        if self.config.consent_callback.is_some() || self.config.endpoint_provider.is_some() {
            return None;
        }
        if let Some(context) = &self.context {
            finalize_span(context, &outcome, &self.config);
        }
        let session = self.session.take()?;
        let (resource, mut spans, http_spans) = session.finish();
        if spans.is_empty() || !preflight(&self.config) || !consent_allows(&self.config) {
            return None;
        }
        filter_spans(&self.config, &mut spans, &http_spans);
        capture_export(resource, spans).await
    }

    /// End the command span and attempt a bounded export.
    pub async fn finish(mut self, outcome: Outcome) {
        if let Some(context) = &self.context {
            finalize_span(context, &outcome, &self.config);
        }
        if let Some(session) = self.session.take() {
            let (resource, spans, http_spans) = session.finish();
            export_if_allowed(self.config, resource, spans, http_spans).await;
        }
    }
}

struct TelemetrySession {
    tracer: opentelemetry_sdk::trace::SdkTracer,
    provider: SdkTracerProvider,
    buffer: SpanBuffer,
    resource: Resource,
    http_spans: Arc<Mutex<HashSet<SpanId>>>,
}

impl TelemetrySession {
    fn new(config: &Config, executable: String) -> Option<Self> {
        if !is_valid_executable(&executable) {
            return None;
        }
        let mut candidates = generic_resource_attributes();
        candidates.extend([
            KeyValue::new(SERVICE_NAME, executable.clone()),
            KeyValue::new(SERVICE_VERSION, sanitize_value(&config.service_version)?),
        ]);
        candidates.extend(config.resource_attributes.iter().cloned());
        let resource_attributes = candidates
            .into_iter()
            .filter_map(|kv| filter_kv(config, FieldScope::Resource, kv))
            .collect::<Vec<_>>();
        let resource = Resource::builder_empty()
            .with_attributes(resource_attributes)
            .build();
        let buffer = SpanBuffer::default();
        let provider = SdkTracerProvider::builder()
            .with_resource(resource.clone())
            .with_sampler(Sampler::AlwaysOn)
            // Otherwise the SDK reads OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT and similar variables.
            .with_span_limits(SpanLimits::default())
            .with_span_processor(buffer.clone())
            .build();
        let tracer = provider.tracer_with_scope(
            InstrumentationScope::builder("cli-otel")
                .with_version(VERSION)
                .build(),
        );
        Some(Self {
            tracer,
            provider,
            http_spans: buffer.http_spans.clone(),
            buffer,
            resource,
        })
    }

    fn finish(self) -> (Resource, Vec<SpanData>, Arc<Mutex<HashSet<SpanId>>>) {
        let _ = self.provider.shutdown();
        (self.resource, self.buffer.drain(), self.http_spans)
    }
}

#[derive(Clone, Default)]
struct SpanBuffer {
    spans: Arc<Mutex<VecDeque<SpanData>>>,
    /// The IDs of spans from `HttpMiddleware` that are open or in the buffer.
    http_spans: Arc<Mutex<HashSet<SpanId>>>,
}

impl SpanBuffer {
    fn drain(&self) -> Vec<SpanData> {
        self.spans
            .lock()
            .map_or_else(|_| Vec::new(), |mut spans| spans.drain(..).collect())
    }
}

impl Debug for SpanBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpanBuffer").finish_non_exhaustive()
    }
}

impl SpanProcessor for SpanBuffer {
    fn on_start(&self, _: &mut opentelemetry_sdk::trace::Span, _: &Context) {}

    fn on_end(&self, span: SpanData) {
        if let Ok(mut spans) = self.spans.lock() {
            spans.push_back(span);
            while spans.len() > MAX_SPANS {
                if let (Some(dropped), Ok(mut ids)) = (spans.pop_front(), self.http_spans.lock()) {
                    ids.remove(&dropped.span_context.span_id());
                }
            }
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
        Ok(())
    }
}

struct ActiveSpan {
    #[allow(dead_code)]
    http_spans: Arc<Mutex<HashSet<SpanId>>>,
    executable_name: String,
    tracer: opentelemetry_sdk::trace::SdkTracer,
    attributes: Mutex<Vec<KeyValue>>,
    command_events: Mutex<BTreeSet<String>>,
    command_args: Mutex<Vec<String>>,
    command_fields: Mutex<Option<(String, Vec<String>)>>,
}

/// Create an application span using the CLI invocation's provider and the
/// current context as its parent. Returns `None` when no command is active.
pub fn start_child_span(
    name: &'static str,
    kind: SpanKind,
    attributes: impl FnOnce() -> Vec<KeyValue>,
) -> Option<impl opentelemetry::trace::Span + 'static> {
    let context = Context::current();
    let active = context.get::<Arc<ActiveSpan>>().cloned()?;
    let mut attrs = attributes();
    attrs.truncate(MAX_ATTRS);
    Some(
        active
            .tracer
            .span_builder(name)
            .with_kind(kind)
            .with_attributes(attrs)
            .start_with_context(&active.tracer, &context),
    )
}

#[cfg(feature = "reqwest-middleware")]
fn register_http_span(span_id: SpanId) {
    let context = Context::current();
    if let Some(active) = context.get::<Arc<ActiveSpan>>() {
        if let Ok(mut spans) = active.http_spans.lock() {
            spans.insert(span_id);
        }
    }
}

#[cfg(feature = "clap")]
fn parse_with_metadata(
    command: &mut clap::Command,
    args: &[OsString],
    context: Option<&Context>,
) -> Result<clap::ArgMatches, clap::Error> {
    match command.try_get_matches_from_mut(args.iter().cloned()) {
        Ok(matches) => {
            if let Some(context) = context {
                set_command_metadata(context, command, &matches);
            }
            Ok(matches)
        }
        Err(error) => {
            if let Some(context) = context {
                set_failed_command_metadata(context, command, args, &error);
            }
            Err(error)
        }
    }
}

#[cfg(feature = "clap")]
fn set_command_metadata(context: &Context, command: &clap::Command, matches: &clap::ArgMatches) {
    use clap::parser::ValueSource;

    let mut command_path = Vec::new();
    let mut flags = BTreeSet::new();
    let mut current_command = command;
    let mut current_matches = matches;

    loop {
        for id in current_matches.ids() {
            if flags.len() >= MAX_ARRAY_ITEMS {
                break;
            }
            if current_matches.value_source(id.as_str()) != Some(ValueSource::CommandLine) {
                continue;
            }
            if let Some(arg) = current_command
                .get_arguments()
                .find(|arg| arg.get_id() == id)
            {
                let name = if let Some(long) = arg.get_long() {
                    format!("--{long}")
                } else if let Some(short) = arg.get_short() {
                    format!("-{short}")
                } else {
                    continue;
                };
                if sanitize_flag(&name).is_some() {
                    flags.insert(name);
                }
            }
        }

        let Some((sub, nested_matches)) = current_matches.subcommand() else {
            break;
        };
        let Some(nested_command) = current_command.find_subcommand(sub) else {
            break;
        };
        let sub_name = nested_command.get_name();
        if command_path.len() >= MAX_COMMAND_DEPTH {
            break;
        }
        let Some(clean) = sanitize_label(sub_name) else {
            break;
        };
        command_path.push(clean);
        current_command = nested_command;
        current_matches = nested_matches;
    }

    write_command_metadata(context, command_path, flags);
}

#[cfg(feature = "clap")]
fn set_failed_command_metadata(
    context: &Context,
    command: &clap::Command,
    args: &[OsString],
    error: &clap::Error,
) {
    let command_path = safe_command_path(command, args);
    let mut flags = BTreeSet::new();
    // Clap reports help as a successful early exit. Record a fixed marker rather
    // than inspecting values, which could contain sensitive user input.
    if error.kind() == clap::error::ErrorKind::DisplayHelp {
        flags.insert("--help".to_owned());
    }
    write_command_metadata(context, command_path, flags);
}

// Only use names from the command tree. Stop on unknown, positional, or ambiguous input.
#[cfg(feature = "clap")]
fn safe_command_path(command: &clap::Command, args: &[OsString]) -> Vec<String> {
    if command.is_multicall_set() {
        return Vec::new();
    }
    let mut current = command;
    let mut path = Vec::new();
    let mut index = usize::from(!command.is_no_binary_name_set());
    while let Some(raw) = args.get(index) {
        let Some(token) = raw.to_str() else { break };
        if token == "--" {
            break;
        }
        if token.starts_with('-') {
            let (name, inline_value) = token
                .split_once('=')
                .map_or((token, false), |(name, _)| (name, true));
            let arg = if let Some(long) = name.strip_prefix("--") {
                current.get_arguments().find(|arg| {
                    arg.get_long() == Some(long)
                        || arg
                            .get_all_aliases()
                            .is_some_and(|aliases| aliases.contains(&long))
                })
            } else if let Some(short) = name
                .strip_prefix('-')
                .filter(|short| short.chars().count() == 1)
            {
                let short = short.chars().next().unwrap();
                current.get_arguments().find(|arg| {
                    arg.get_short() == Some(short)
                        || arg
                            .get_all_short_aliases()
                            .is_some_and(|aliases| aliases.contains(&short))
                })
            } else {
                None
            };
            let Some(arg) = arg else { break };
            let range = arg.get_num_args();
            let (min, max) = range.map_or_else(
                || {
                    if arg.get_action().takes_values() {
                        (1, 1)
                    } else {
                        (0, 0)
                    }
                },
                |range| (range.min_values(), range.max_values()),
            );
            match (min, max, inline_value) {
                (0, 0, false) => index += 1,
                (1, 1, true) => index += 1,
                (1, 1, false) if !arg.is_require_equals_set() => {
                    let Some(value) = args.get(index + 1).and_then(|value| value.to_str()) else {
                        break;
                    };
                    if value == "--"
                        || (value.starts_with('-') && !arg.is_allow_hyphen_values_set())
                    {
                        break;
                    }
                    index += 2;
                }
                _ => break,
            }
            continue;
        }
        // A positional value can have the same spelling as a subcommand.
        if current.get_arguments().any(|arg| arg.get_index().is_some()) {
            break;
        }
        let Some(next) = current.find_subcommand(token) else {
            break;
        };
        let Some(name) = sanitize_label(next.get_name()) else {
            break;
        };
        if path.len() >= MAX_COMMAND_DEPTH {
            break;
        }
        path.push(name);
        current = next;
        index += 1;
    }
    path
}

#[cfg(feature = "clap")]
fn write_command_metadata(context: &Context, command_path: Vec<String>, flags: BTreeSet<String>) {
    let Some(active) = context.get::<Arc<ActiveSpan>>().cloned() else {
        return;
    };
    let command = command_path.join(" ");
    let mut args = vec![active.executable_name.clone()];
    args.extend(command_path.into_iter().take(MAX_COMMAND_DEPTH));
    let remaining = MAX_COMMAND_ARGS.saturating_sub(args.len());
    let flags: Vec<String> = flags
        .into_iter()
        .filter_map(|flag| sanitize_flag(&flag))
        .take(remaining)
        .collect();
    args.extend(flags.iter().cloned());
    context.span().update_name(args.join(" "));
    if let Ok(mut command_args) = active.command_args.lock() {
        *command_args = args;
    };
    if let Ok(mut command_fields) = active.command_fields.lock() {
        *command_fields = Some((command, flags));
    };
}

fn finalize_span(context: &Context, outcome: &Outcome, config: &Config) {
    let span = context.span();
    span.set_attribute(KeyValue::new(
        PROCESS_EXIT_CODE,
        i64::from(outcome.exit_code),
    ));
    span.set_attribute(KeyValue::new(
        CLI_TERMINATION_REASON,
        outcome.termination.as_str(),
    ));

    if let Some(active) = context.get::<Arc<ActiveSpan>>() {
        if let Ok(command_fields) = active.command_fields.lock() {
            if let Some((command, flags)) = command_fields.as_ref() {
                if !command.is_empty() {
                    span.set_attribute(KeyValue::new(CLI_COMMAND, command.clone()));
                }
                span.set_attribute(KeyValue::new(
                    CLI_FLAGS,
                    Value::Array(Array::String(
                        flags.iter().cloned().map(Into::into).collect(),
                    )),
                ));
            }
        }
        if let Ok(command_args) = active.command_args.lock() {
            span.set_attribute(KeyValue::new(
                PROCESS_COMMAND_ARGS,
                Value::Array(Array::String(
                    command_args
                        .iter()
                        .take(MAX_COMMAND_ARGS)
                        .filter_map(|arg| sanitize_flag_or_label(arg))
                        .map(Into::into)
                        .collect(),
                )),
            ));
        }
        if let Ok(attributes) = active.attributes.lock() {
            for attr in attributes.iter() {
                span.set_attribute(attr.clone());
            }
        }
        if let Ok(events) = active.command_events.lock() {
            for name in events
                .iter()
                .filter(|name| config.allowed_command_events.contains(*name))
            {
                let permitted = config.allowlist.as_ref().is_none_or(|allowlist| {
                    allowlist(
                        FieldScope::Extension,
                        "cli.event".to_owned(),
                        Value::from(name.clone()),
                    )
                });
                if permitted {
                    span.add_event(name.clone(), Vec::new());
                }
            }
        }
    }
    if outcome.exit_code != 0 {
        let error_type = bounded_error_category(config, outcome.error_type.as_deref());
        span.set_attribute(KeyValue::new(ERROR_TYPE, error_type));
        span.set_status(Status::error(""));
    }
    span.end();
}

fn bounded_error_category(config: &Config, category: Option<&str>) -> String {
    category
        .and_then(sanitize_label)
        .filter(|value| {
            matches!(value.as_str(), "error" | "argument_parse")
                || config.allowed_error_categories.contains(value)
        })
        .unwrap_or_else(|| "error".to_owned())
}

/// Command-span fields that only the library sets. `cli.agent.session.id` is generated
/// from a hashed session ID; the others come from parsing and the final outcome.
const RESERVED_COMMAND_KEYS: &[&str] = &[
    CLI_AGENT_SESSION_ID,
    CLI_ACCOUNT_ID,
    CLI_USER_ID,
    CLI_ACCOUNT_USER_ID,
    ERROR_TYPE,
    PROCESS_EXECUTABLE_NAME,
    PROCESS_PID,
    PROCESS_EXIT_CODE,
    PROCESS_INTERACTIVE,
    PROCESS_COMMAND_ARGS,
    CLI_TERMINATION_REASON,
    CLI_COMMAND,
    CLI_FLAGS,
];

pub fn record_attribute(attribute: KeyValue) {
    let Some(key) = sanitize_key(attribute.key.as_str()) else {
        return;
    };
    // Library-generated fields: applications cannot replace them.
    if RESERVED_COMMAND_KEYS.contains(&key.as_str()) {
        return;
    }
    let Some(value) = sanitize_value_kind(attribute.value) else {
        return;
    };
    store_attribute(KeyValue::new(key, value));
}

/// Record a registered, attribute-free product event on the root command span.
pub fn record_command_event(name: &str) {
    let Some(name) = sanitize_label(name) else {
        return;
    };
    let context = Context::current();
    let Some(active) = context.get::<Arc<ActiveSpan>>() else {
        return;
    };
    if let Ok(mut events) = active.command_events.lock() {
        if events.len() < MAX_ARRAY_ITEMS {
            events.insert(name);
        }
    };
}

/// Whether the current task is inside an active command telemetry session.
pub fn is_recording_command() -> bool {
    Context::current().get::<Arc<ActiveSpan>>().is_some()
}

/// Record positive numeric customer account IDs on the current command span.
/// Empty, invalid, or more than 32 IDs clear this field and its account/user pairs.
pub fn record_account_ids(ids: &[i64]) {
    if ids.is_empty() || ids.len() > MAX_ARRAY_ITEMS || ids.iter().any(|id| *id <= 0) {
        clear_identifier_attribute(CLI_ACCOUNT_ID);
        return;
    }
    let values: Vec<_> = ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Into::into)
        .collect();
    store_attribute(KeyValue::new(
        CLI_ACCOUNT_ID,
        Value::Array(Array::String(values)),
    ));
}

/// Record pseudonymous SHA-256 user IDs on the current command span.
/// Raw names, emails, credentials and arbitrary strings are not accepted. Empty or
/// invalid input clears this field and its account/user pairs.
pub fn record_user_ids(ids: &[String]) {
    if ids.is_empty()
        || ids.len() > MAX_ARRAY_ITEMS
        || ids.iter().any(|id| {
            id.len() != 64
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        clear_identifier_attribute(CLI_USER_ID);
        return;
    }
    let values: Vec<_> = ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Into::into)
        .collect();
    store_attribute(KeyValue::new(
        CLI_USER_ID,
        Value::Array(Array::String(values)),
    ));
}

/// Record known account/user associations without inferring pairs across profiles.
/// Pairs are exported only when both identifiers are also recorded and allowed;
/// the call order does not matter. Empty or invalid input clears prior pairs.
pub fn record_account_user_ids(pairs: &[(i64, String)]) {
    if pairs.is_empty()
        || pairs.len() > MAX_ARRAY_ITEMS
        || pairs.iter().any(|(account, user)| {
            *account <= 0
                || user.len() != 64
                || !user
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        clear_identifier_attribute(CLI_ACCOUNT_USER_ID);
        return;
    }
    let values: Vec<_> = pairs
        .iter()
        .map(|(account, user)| format!("{account}:{user}"))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Into::into)
        .collect();
    store_attribute(KeyValue::new(
        CLI_ACCOUNT_USER_ID,
        Value::Array(Array::String(values)),
    ));
}

fn clear_identifier_attribute(key: &'static str) {
    let context = Context::current();
    let Some(active) = context.get::<Arc<ActiveSpan>>() else {
        return;
    };
    if let Ok(mut attrs) = active.attributes.lock() {
        attrs.retain(|attribute| {
            let name = attribute.key.as_str();
            name != key
                && !(matches!(key, CLI_ACCOUNT_ID | CLI_USER_ID) && name == CLI_ACCOUNT_USER_ID)
        });
    };
}

/// Set an attribute of the command span, replacing an earlier value.
fn store_attribute(attribute: KeyValue) {
    let context = Context::current();
    let Some(active) = context.get::<Arc<ActiveSpan>>() else {
        return;
    };
    if let Ok(mut attrs) = active.attributes.lock() {
        if let Some(existing) = attrs
            .iter_mut()
            .find(|existing| existing.key == attribute.key)
        {
            *existing = attribute;
        } else if attrs.len() < MAX_ATTRS {
            attrs.push(attribute);
        }
    };
}

pub fn with_current_context<F: Future>(future: F) -> impl Future<Output = F::Output> {
    future.with_current_context()
}

async fn export_if_allowed(
    config: Config,
    resource: Resource,
    mut spans: Vec<SpanData>,
    http_spans: Arc<Mutex<HashSet<SpanId>>>,
) {
    if spans.is_empty() {
        return;
    }
    if !consent_allows(&config) {
        return;
    }
    filter_spans(&config, &mut spans, &http_spans);
    let timeout = config.timeout;
    let _ = tokio::time::timeout(timeout, async move {
        let endpoint = resolve_endpoint(&config)?;
        if !consent_allows(&config) {
            return Some(());
        }
        let tls_settings = config.tls_settings.clone();
        #[cfg(feature = "command-failure-logs")]
        let failure_logs_enabled = config.command_failure_logs;
        let client = BoundaryHttpClient::new(
            endpoint.clone(),
            timeout,
            tls_settings,
            Arc::new(move || consent_allows(&config)),
            #[cfg(feature = "command-failure-logs")]
            failure_logs_enabled,
        )?;
        let exporter_builder = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint.url.as_str().to_owned())
            .with_protocol(Protocol::HttpBinary)
            .with_timeout(timeout)
            // Otherwise the exporter reads the compression from OTEL variables. The client applies
            // the compression of the endpoint.
            .with_compression(opentelemetry_otlp::Compression::Gzip)
            .with_http_client(client);
        let mut exporter = exporter_builder.build().ok()?;
        exporter.set_resource(&resource);
        exporter.export(spans).await.ok()?;
        Some(())
    })
    .await;
}

fn filter_spans(config: &Config, spans: &mut [SpanData], http_spans: &Arc<Mutex<HashSet<SpanId>>>) {
    for span in spans {
        let command = span.span_kind == SpanKind::Internal;
        let http = http_spans
            .lock()
            .map(|ids| ids.contains(&span.span_context.span_id()))
            .unwrap_or(false);
        span.attributes = std::mem::take(&mut span.attributes)
            .into_iter()
            .filter_map(|kv| {
                let scope = if command
                    && matches!(
                        kv.key.as_str(),
                        PROCESS_EXECUTABLE_NAME
                            | PROCESS_PID
                            | PROCESS_EXIT_CODE
                            | PROCESS_COMMAND_ARGS
                            | PROCESS_INTERACTIVE
                            | CLI_COMMAND
                            | CLI_FLAGS
                            | CLI_ACCOUNT_ID
                            | CLI_USER_ID
                            | CLI_ACCOUNT_USER_ID
                            | ERROR_TYPE
                            | CLI_TERMINATION_REASON
                    ) {
                    FieldScope::Command
                } else {
                    FieldScope::Extension
                };
                if matches!(
                    kv.key.as_str(),
                    CLI_ACCOUNT_ID | CLI_USER_ID | CLI_ACCOUNT_USER_ID
                ) {
                    if command && span.parent_span_id == SpanId::INVALID {
                        filter_identifier_attribute(config, kv)
                    } else {
                        None
                    }
                } else if kv.key.as_str() == CLI_AGENT_SESSION_ID {
                    if command && span.parent_span_id == SpanId::INVALID {
                        filter_agent_session_attribute(config, kv)
                    } else {
                        None
                    }
                } else if command
                    && span.parent_span_id == SpanId::INVALID
                    && scope == FieldScope::Extension
                    && (config
                        .allowed_command_attributes
                        .contains_key(kv.key.as_str())
                        || config.allowed_command_bools.contains(kv.key.as_str()))
                {
                    filter_registered_command_attribute(config, kv)
                } else if http
                    && config.allowlist.is_none()
                    && matches!(
                        kv.key.as_str(),
                        "http.request.method"
                            | "http.response.status_code"
                            | "server.address"
                            | "server.port"
                            | ERROR_TYPE
                    )
                {
                    let key = sanitize_key(kv.key.as_str())?;
                    let value = sanitize_value_kind(kv.value)?;
                    Some(KeyValue::new(key, value))
                } else {
                    filter_kv(config, scope, kv)
                }
            })
            .collect();
        keep_last_values(&mut span.attributes);
        retain_consistent_identity_pairs(&mut span.attributes);
        for event in &mut span.events.events {
            event.attributes = std::mem::take(&mut event.attributes)
                .into_iter()
                .filter_map(|kv| filter_kv(config, FieldScope::Extension, kv))
                .collect();
        }
        for link in &mut span.links.links {
            link.attributes = std::mem::take(&mut link.attributes)
                .into_iter()
                .filter_map(|kv| filter_kv(config, FieldScope::Extension, kv))
                .collect();
        }
    }
}

/// The SDK keeps every value that is set for a key, but keys have to be unique in OTLP.
fn keep_last_values(attributes: &mut Vec<KeyValue>) {
    let mut seen = HashSet::new();
    attributes.reverse();
    attributes.retain(|attribute| seen.insert(attribute.key.clone()));
    attributes.reverse();
}

// Reconcile only after filtering, so call order and caller allowlists cannot
// leave a pair that refers to an absent or rejected account or user.
fn retain_consistent_identity_pairs(attributes: &mut Vec<KeyValue>) {
    let values_for = |key: &str| -> BTreeSet<String> {
        attributes
            .iter()
            .find(|attribute| attribute.key.as_str() == key)
            .and_then(|attribute| match &attribute.value {
                Value::Array(Array::String(values)) => Some(
                    values
                        .iter()
                        .map(|value| value.as_ref().to_owned())
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default()
    };
    let accounts = values_for(CLI_ACCOUNT_ID);
    let users = values_for(CLI_USER_ID);
    for attribute in attributes
        .iter_mut()
        .filter(|attribute| attribute.key.as_str() == CLI_ACCOUNT_USER_ID)
    {
        if let Value::Array(Array::String(pairs)) = &mut attribute.value {
            pairs.retain(|pair| {
                pair.as_ref()
                    .split_once(':')
                    .is_some_and(|(account, user)| {
                        accounts.contains(account) && users.contains(user)
                    })
            });
        }
    }
    attributes.retain(|attribute| {
        attribute.key.as_str() != CLI_ACCOUNT_USER_ID
            || matches!(&attribute.value, Value::Array(Array::String(pairs)) if !pairs.is_empty())
    });
}

#[cfg(feature = "background-export")]
#[derive(Clone, Debug, Default)]
struct CaptureClient(Arc<Mutex<Option<Vec<u8>>>>);

#[cfg(feature = "background-export")]
#[async_trait]
impl HttpClient for CaptureClient {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        // Force gzip on the SDK exporter so ambient OTEL compression settings cannot affect encoding.
        let payload = gunzip(request.body())?;
        if payload.is_empty() || payload.len() > MAX_BODY_BYTES {
            return Err("telemetry body too large or empty".into());
        }
        *self.0.lock().map_err(|_| "telemetry capture lock")? = Some(payload);
        Ok(Response::builder().status(200).body(Bytes::new())?)
    }
}

#[cfg(feature = "background-export")]
async fn capture_export(resource: Resource, spans: Vec<SpanData>) -> Option<Vec<u8>> {
    let capture = CaptureClient::default();
    let mut exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint("http://127.0.0.1/v1/traces")
        .with_protocol(Protocol::HttpBinary)
        .with_compression(opentelemetry_otlp::Compression::Gzip)
        .with_http_client(capture.clone())
        .build()
        .ok()?;
    exporter.set_resource(&resource);
    exporter.export(spans).await.ok()?;
    let payload = capture.0.lock().ok()?.take();
    payload
}

/// Maximum number of filtered OTLP bytes accepted by the background sender.
#[cfg(feature = "background-export")]
pub const MAX_BACKGROUND_PAYLOAD: usize = MAX_BODY_BYTES;

/// Best-effort export of a complete, filtered OTLP trace payload in a separate process.
/// The application must reconstruct its configuration and perform an authenticated handoff.
#[cfg(feature = "background-export")]
pub async fn export_background(config: Config, payload: &[u8]) {
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use prost::Message;
    if payload.is_empty()
        || payload.len() > MAX_BODY_BYTES
        || ExportTraceServiceRequest::decode(payload).is_err()
        || config.consent_callback.is_some()
        || config.endpoint_provider.is_some()
        || !preflight(&config)
        || !consent_allows(&config)
    {
        return;
    }
    let Some(endpoint) = resolve_endpoint(&config) else {
        return;
    };
    let body = match endpoint.compression {
        TransportCompression::None => payload.to_vec(),
        TransportCompression::Gzip => match gzip(payload) {
            Ok(body) => body,
            Err(_) => return,
        },
    };
    let timeout = config.timeout;
    let tls_settings = config.tls_settings.clone();
    #[cfg(feature = "command-failure-logs")]
    let failure_logs_enabled = config.command_failure_logs;
    let Some(client) = BoundaryHttpClient::new(
        endpoint,
        timeout,
        tls_settings,
        Arc::new(move || consent_allows(&config)),
        #[cfg(feature = "command-failure-logs")]
        failure_logs_enabled,
    ) else {
        return;
    };
    let _ = tokio::time::timeout(timeout, client.send(&body)).await;
}

fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

/// Stops one byte after the size limit, so callers have to check the length.
fn gunzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut decoded)?;
    Ok(decoded)
}

/// Looks up names on a thread that nothing waits for. The default resolver uses a blocking task,
/// which holds up the end of the Tokio runtime for as long as the lookup takes.
struct DetachedResolver;

impl Resolve for DetachedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        look_up_on_thread(move || (name.as_str(), 0).to_socket_addrs())
    }
}

fn look_up_on_thread<I>(look_up: impl FnOnce() -> std::io::Result<I> + Send + 'static) -> Resolving
where
    I: Iterator<Item = SocketAddr> + Send + 'static,
{
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("cli-otel-dns".to_owned())
        .spawn(move || {
            let _ = sender.send(look_up());
        });
    Box::pin(async move {
        thread?;
        Ok(Box::new(receiver.await??) as Addrs)
    })
}

fn resolve_endpoint(config: &Config) -> Option<Endpoint> {
    if !config.tls_settings_valid {
        return None;
    }
    let endpoint = if let Some(provider) = &config.endpoint_provider {
        provider()?
    } else {
        config.endpoint.clone()?
    };
    let mut endpoint = endpoint;
    for (name, value) in &config.endpoint_headers {
        endpoint.headers.insert(name, value.clone());
    }
    secure_endpoint(endpoint)
}

#[derive(Clone)]
struct BoundaryHttpClient {
    endpoint: Url,
    headers: HeaderMap,
    compression: TransportCompression,
    inner: reqwest::Client,
    allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    #[cfg(feature = "command-failure-logs")]
    failure_logs_enabled: bool,
    #[cfg(feature = "command-failure-logs")]
    timeout: Duration,
}

impl std::fmt::Debug for BoundaryHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundaryHttpClient").finish_non_exhaustive()
    }
}

impl BoundaryHttpClient {
    fn new(
        endpoint: Endpoint,
        timeout: Duration,
        tls_settings: TlsSettings,
        allowed: Arc<dyn Fn() -> bool + Send + Sync>,
        #[cfg(feature = "command-failure-logs")] failure_logs_enabled: bool,
    ) -> Option<Self> {
        let endpoint = secure_endpoint(endpoint)?;
        // Use rustls with ring only (no aws-lc / http3 stack).
        // Keep the existing ring provider; it does not support post-quantum algorithms.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Never follow redirects: each destination must pass the endpoint security policy.
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .dns_resolver(DetachedResolver)
            .redirect(reqwest::redirect::Policy::none());
        if is_loopback_url(&endpoint.url) {
            builder = builder.no_proxy();
        }
        if let Some(certificate) = tls_settings.root_certificate {
            builder =
                builder.add_root_certificate(reqwest::Certificate::from_pem(&certificate).ok()?);
        }
        if let Some(identity) = tls_settings.client_identity {
            builder = builder.identity(reqwest::Identity::from_pem(&identity).ok()?);
        }
        let inner = builder.build().ok()?;
        Some(Self {
            endpoint: endpoint.url,
            headers: endpoint.headers,
            compression: endpoint.compression,
            inner,
            allowed,
            #[cfg(feature = "command-failure-logs")]
            failure_logs_enabled,
            #[cfg(feature = "command-failure-logs")]
            timeout,
        })
    }
}

#[async_trait]
impl HttpClient for BoundaryHttpClient {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        // The exporter always compresses.
        match self.compression {
            TransportCompression::Gzip => self.send(request.body()).await,
            TransportCompression::None => self.send(&gunzip(request.body())?).await,
        }
    }
}

impl BoundaryHttpClient {
    /// Send a payload that has the compression of the endpoint.
    async fn send(&self, body: &[u8]) -> Result<Response<Bytes>, HttpError> {
        if !(self.allowed)() {
            return Err("telemetry disabled by consent callback".into());
        }
        if body.len() > MAX_BODY_BYTES {
            return Err("telemetry body too large".into());
        }

        #[cfg(feature = "command-failure-logs")]
        let logs_request = if self.failure_logs_enabled {
            command_failure_logs_endpoint(&self.endpoint).and_then(|logs_url| {
                let payload =
                    failure_logs::encode_failure_logs_for_transport(body, self.compression)?;
                Some((logs_url, payload))
            })
        } else {
            None
        };

        let traces = self.post_protobuf(self.endpoint.clone(), body);
        #[cfg(feature = "command-failure-logs")]
        if let Some((logs_url, logs_payload)) = logs_request {
            let logs = self.post_protobuf(logs_url, &logs_payload);
            let joined = tokio::time::timeout(self.timeout, async { tokio::join!(traces, logs) })
                .await
                .map_err(|_| -> HttpError { "telemetry export timeout".into() })?;
            let (traces_result, logs_result) = joined;
            let traces_response = traces_result?;
            if !traces_response.status().is_success() {
                return Err(format!("telemetry export status {}", traces_response.status()).into());
            }
            let logs_response = logs_result?;
            if !logs_response.status().is_success() {
                return Err(
                    format!("telemetry logs export status {}", logs_response.status()).into(),
                );
            }
            let bytes = logs_response.bytes().await?;
            return Ok(Response::builder()
                .status(traces_response.status())
                .body(bytes)?);
        }

        let response = traces.await?;
        let status = response.status();
        let bytes = response.bytes().await?;
        if !status.is_success() {
            return Err(format!("telemetry export status {status}").into());
        }
        let builder = Response::builder().status(status);
        Ok(builder.body(bytes)?)
    }

    async fn post_protobuf(
        &self,
        endpoint: Url,
        payload: &[u8],
    ) -> Result<reqwest::Response, HttpError> {
        let mut outbound = HeaderMap::new();
        outbound.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        if matches!(self.compression, TransportCompression::Gzip) {
            outbound.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        for (name, value) in &self.headers {
            outbound.insert(name, value.clone());
        }
        let result = self
            .inner
            .post(endpoint)
            .headers(outbound)
            .body(payload.to_vec())
            .send()
            .await;
        if env::var_os("CLI_OTEL_DEBUG_EXPORT").is_some() {
            let mut stderr = std::io::stderr().lock();
            let _ = match &result {
                Ok(response) => writeln!(stderr, "cli-otel http status: {}", response.status()),
                Err(_) => writeln!(stderr, "cli-otel http request failed"),
            };
        }
        Ok(result?)
    }
}

fn preflight(config: &Config) -> bool {
    if config.endpoint.is_none() && config.endpoint_provider.is_none() {
        return false;
    }
    if matches!(
        config.env_consent,
        ConsentSource::ExplicitOptOut | ConsentSource::MalformedEnvironment
    ) {
        return false;
    }
    if !consent_allows(config) {
        return false;
    }
    config.env_consent != ConsentSource::ImplicitDefault || config.enabled_by_default
}

fn consent_allows(config: &Config) -> bool {
    if matches!(
        config.env_consent,
        ConsentSource::ExplicitOptOut | ConsentSource::MalformedEnvironment
    ) {
        return false;
    }
    if let Some(callback) = &config.consent_callback {
        let context = ConsentContext {
            source: config.env_consent,
        };
        return std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(context)))
            .unwrap_or(false);
    }
    true
}

fn filter_identifier_attribute(config: &Config, kv: KeyValue) -> Option<KeyValue> {
    let Value::Array(Array::String(values)) = &kv.value else {
        return None;
    };
    if values.is_empty() || values.len() > MAX_ARRAY_ITEMS {
        return None;
    }
    let valid = match kv.key.as_str() {
        CLI_ACCOUNT_ID => values.iter().all(|value| {
            value
                .as_ref()
                .parse::<i64>()
                .is_ok_and(|id| id > 0 && id.to_string() == value.as_ref())
        }),
        CLI_USER_ID => values.iter().all(|value| {
            let value: &str = value.as_ref();
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }),
        CLI_ACCOUNT_USER_ID => values.iter().all(|value| {
            let Some((account, user)) = value.as_ref().split_once(':') else {
                return false;
            };
            account
                .parse::<i64>()
                .is_ok_and(|id| id > 0 && id.to_string() == account)
                && user.len() == 64
                && user
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }),
        _ => false,
    };
    if !valid {
        return None;
    }
    if kv.key.as_str() == CLI_ACCOUNT_USER_ID {
        if let Some(allowlist) = &config.allowlist {
            let mut accounts = Vec::new();
            let mut users = Vec::new();
            for value in values {
                let (account, user) = value.as_ref().split_once(':')?;
                accounts.push(account.to_owned().into());
                users.push(user.to_owned().into());
            }
            if !allowlist(
                FieldScope::Command,
                CLI_ACCOUNT_ID.to_owned(),
                Value::Array(Array::String(accounts)),
            ) || !allowlist(
                FieldScope::Command,
                CLI_USER_ID.to_owned(),
                Value::Array(Array::String(users)),
            ) {
                return None;
            }
        }
    }
    let key = sanitize_key(kv.key.as_str())?;
    let value = sanitize_value_kind(kv.value)?;
    if let Some(allowlist) = &config.allowlist {
        if !allowlist(FieldScope::Command, key.clone(), value.clone()) {
            return None;
        }
    }
    Some(KeyValue::new(key, value))
}

fn filter_registered_command_attribute(config: &Config, kv: KeyValue) -> Option<KeyValue> {
    let key = sanitize_key(kv.key.as_str())?;
    let approved = match &kv.value {
        Value::Bool(_) => config.allowed_command_bools.contains(&key),
        Value::String(value) => config
            .allowed_command_attributes
            .get(&key)
            .is_some_and(|allowed| allowed.contains(value.as_str())),
        Value::Array(Array::String(values)) => config
            .allowed_command_attributes
            .get(&key)
            .is_some_and(|allowed| {
                !values.is_empty()
                    && values.len() <= MAX_ARRAY_ITEMS
                    && values.iter().all(|value| allowed.contains(value.as_ref()))
            }),
        _ => false,
    };
    if !approved {
        return None;
    }
    let value = sanitize_value_kind(kv.value)?;
    if let Some(allowlist) = &config.allowlist {
        if !allowlist(FieldScope::Extension, key.clone(), value.clone()) {
            return None;
        }
    }
    Some(KeyValue::new(key, value))
}

fn filter_agent_session_attribute(config: &Config, kv: KeyValue) -> Option<KeyValue> {
    let Value::String(value) = sanitize_value_kind(kv.value)? else {
        return None;
    };
    if value.as_str().len() != 64
        || !value
            .as_str()
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let value = Value::String(value);
    if let Some(allowlist) = &config.allowlist {
        if !allowlist(
            FieldScope::Extension,
            CLI_AGENT_SESSION_ID.to_owned(),
            value.clone(),
        ) {
            return None;
        }
    }
    Some(KeyValue::new(CLI_AGENT_SESSION_ID, value))
}

fn filter_kv(config: &Config, scope: FieldScope, kv: KeyValue) -> Option<KeyValue> {
    let key = sanitize_key(kv.key.as_str())?;
    if matches!(
        key.as_str(),
        CLI_AGENT_SESSION_ID | CLI_ACCOUNT_ID | CLI_USER_ID | CLI_ACCOUNT_USER_ID
    ) {
        return None;
    }
    let value = sanitize_value_kind(kv.value)?;
    if let Some(allowlist) = &config.allowlist {
        if !allowlist(scope, key.clone(), value.clone()) {
            return None;
        }
    } else if scope == FieldScope::Extension
        && !matches!(
            key.as_str(),
            CLI_AGENT_NAME | CLI_CI_PROVIDER | GEN_AI_AGENT_ID
        )
    {
        return None;
    }
    Some(KeyValue::new(key, value))
}

fn resolve_env_consent_from_values(
    prefix: &str,
    get: impl Fn(&str) -> Option<OsString>,
) -> ConsentSource {
    let env_key = format!("{prefix}_TELEMETRY");
    let do_not_track = get("DO_NOT_TRACK").map_or(BoolEnv::Missing, parse_bool_os);
    let scoped = get(&env_key).map_or(BoolEnv::Missing, parse_bool_os);
    let sdk_disabled = get("OTEL_SDK_DISABLED")
        .map(parse_bool_os)
        .is_some_and(|value| matches!(value, BoolEnv::True));
    let unsupported_exporter = get("OTEL_TRACES_EXPORTER")
        .and_then(|value| value.into_string().ok())
        .is_some_and(|value| !value.trim().eq_ignore_ascii_case("otlp"));
    if sdk_disabled || unsupported_exporter {
        return ConsentSource::ExplicitOptOut;
    }
    match (do_not_track, scoped) {
        (BoolEnv::Malformed, _) | (_, BoolEnv::Malformed) => ConsentSource::MalformedEnvironment,
        (BoolEnv::True, _) | (_, BoolEnv::False) => ConsentSource::ExplicitOptOut,
        (_, BoolEnv::True) => ConsentSource::ExplicitOptIn,
        _ => ConsentSource::ImplicitDefault,
    }
}

fn resolve_endpoint_from_values(
    prefix: &str,
    get: impl Fn(&str) -> Option<OsString>,
) -> Option<Endpoint> {
    let traces_protocol = get("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL");
    let protocol = traces_protocol.or_else(|| get("OTEL_EXPORTER_OTLP_PROTOCOL"));
    if let Some(protocol) = protocol {
        if !protocol
            .to_str()?
            .trim()
            .eq_ignore_ascii_case("http/protobuf")
        {
            return None;
        }
    }

    let trace_endpoint = get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
    let global_endpoint = get("OTEL_EXPORTER_OTLP_ENDPOINT");
    let legacy_endpoint = get(&format!("{prefix}_OTLP_ENDPOINT"));
    let (raw_endpoint, append_trace_path, scoped_endpoint) = if let Some(value) = trace_endpoint {
        (value, false, false)
    } else if let Some(value) = global_endpoint {
        (value, true, false)
    } else {
        (legacy_endpoint?, false, true)
    };
    let raw_endpoint = raw_endpoint.to_str()?;
    let mut url = Url::parse(raw_endpoint.trim()).ok()?;
    if append_trace_path {
        let mut segments = url.path_segments_mut().ok()?;
        segments.pop_if_empty().push("v1").push("traces");
    }

    let trace_headers = get("OTEL_EXPORTER_OTLP_TRACES_HEADERS");
    let global_headers = get("OTEL_EXPORTER_OTLP_HEADERS");
    let raw_headers = trace_headers.or(global_headers);
    let mut headers = parse_header_env(raw_headers.as_deref().and_then(OsStr::to_str))?;
    if scoped_endpoint && !headers.contains_key(AUTHORIZATION) {
        if let Some(api_key) = get(&format!("{prefix}_OTLP_API_KEY")) {
            let api_key = api_key.to_str()?.trim();
            if api_key.is_empty() {
                return None;
            }
            let value = HeaderValue::from_str(&format!("Bearer {api_key}")).ok()?;
            headers.insert(AUTHORIZATION, value);
        }
    }

    let compression_value = get("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION")
        .or_else(|| get("OTEL_EXPORTER_OTLP_COMPRESSION"));
    let compression = match compression_value.as_deref().and_then(OsStr::to_str) {
        Some(value) if value.trim().eq_ignore_ascii_case("gzip") => TransportCompression::Gzip,
        Some(value) if value.trim().eq_ignore_ascii_case("none") => TransportCompression::None,
        Some(_) => return None,
        None => TransportCompression::None,
    };

    secure_endpoint(Endpoint {
        url,
        headers,
        compression,
    })
}

fn resolve_scoped_endpoint(
    prefix: &str,
    default_endpoint: Option<(&str, &str)>,
    get: impl Fn(&str) -> Option<OsString>,
) -> Option<Endpoint> {
    let override_url = get(&format!("{prefix}_OTLP_ENDPOINT"));
    let (url, key) = if let Some(url) = override_url {
        (
            url.into_string().ok()?,
            get(&format!("{prefix}_OTLP_API_KEY")),
        )
    } else {
        let (url, key) = default_endpoint?;
        (url.to_owned(), Some(OsString::from(key)))
    };
    let mut endpoint = Endpoint::new(Url::parse(url.trim()).ok()?);
    if let Some(key) = key {
        let key = key.to_str()?.trim();
        if key.is_empty() {
            return None;
        }
        endpoint.headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {key}")).ok()?,
        );
    }
    secure_endpoint(endpoint)
}

fn parse_header_env(raw: Option<&str>) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    let Some(raw) = raw else {
        return Some(headers);
    };
    if raw.trim().is_empty() {
        return Some(headers);
    }
    for pair in raw.split(',') {
        let (name, value) = pair.split_once('=')?;
        let name = HeaderName::from_bytes(name.trim().as_bytes()).ok()?;
        let value = percent_decode_str(value.trim()).decode_utf8().ok()?;
        headers.insert(name, HeaderValue::from_str(&value).ok()?);
    }
    Some(headers)
}

fn resolve_tls_settings_from_values(
    get: impl Fn(&str) -> Option<OsString>,
) -> Result<TlsSettings, ()> {
    let ca_path = get("OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE")
        .or_else(|| get("OTEL_EXPORTER_OTLP_CERTIFICATE"));
    let client_certificate = get("OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE")
        .or_else(|| get("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"));
    let client_key = get("OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY")
        .or_else(|| get("OTEL_EXPORTER_OTLP_CLIENT_KEY"));

    let read = |path: OsString| {
        let path = PathBuf::from(path);
        if !path.is_file() {
            return Err(());
        }
        std::fs::read(path).map_err(|_| ())
    };
    let root_certificate = ca_path.map(read).transpose()?;
    let client_identity = match (client_certificate, client_key) {
        (None, None) => None,
        (Some(certificate), Some(key)) => {
            let mut identity = read(certificate)?;
            identity.push(b'\n');
            identity.extend(read(key)?);
            Some(identity)
        }
        _ => return Err(()),
    };
    Ok(TlsSettings {
        root_certificate,
        client_identity,
    })
}

fn resolve_service_version(prefix: &str, get: impl Fn(&str) -> Option<OsString>) -> String {
    get(&format!("{prefix}_VERSION"))
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SERVICE_VERSION.to_owned())
}

fn resolve_timeout_from_values(
    prefix: &str,
    get: impl Fn(&str) -> Option<OsString>,
) -> Option<Duration> {
    [
        get("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT"),
        get("OTEL_EXPORTER_OTLP_TIMEOUT"),
        get(&format!("{prefix}_OTLP_TIMEOUT")),
    ]
    .into_iter()
    .flatten()
    .find_map(|raw| {
        let millis = raw.to_str()?.trim().parse::<u64>().ok()?;
        (millis > 0).then(|| Duration::from_millis(millis))
    })
}

fn secure_endpoint(mut endpoint: Endpoint) -> Option<Endpoint> {
    if !endpoint.url.username().is_empty()
        || endpoint.url.password().is_some()
        || endpoint.url.query().is_some()
        || endpoint.url.fragment().is_some()
    {
        return None;
    }
    match endpoint.url.scheme() {
        "https" => Some(endpoint),
        "http" if is_loopback_url(&endpoint.url) => {
            endpoint.headers.remove(AUTHORIZATION);
            endpoint.headers.remove("api-key");
            endpoint.headers.remove("x-api-key");
            Some(endpoint)
        }
        _ => None,
    }
}

fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    // IPv6 addresses have brackets in a URL.
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || address
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn generic_resource_attributes() -> Vec<KeyValue> {
    let os_type = match env::consts::OS {
        "macos" => "darwin",
        os => os,
    };
    let architecture = architecture_name(env::consts::ARCH).unwrap_or(env::consts::ARCH);
    vec![
        KeyValue::new(OS_TYPE, os_type),
        KeyValue::new(HOST_ARCH, architecture),
    ]
}

fn architecture_name(architecture: &str) -> Option<&'static str> {
    Some(match architecture {
        "aarch64" | "arm64" => "arm64",
        "x86_64" | "amd64" => "amd64",
        "i386" | "i686" | "x86" => "x86",
        "arm" | "armv7l" | "arm32" => "arm32",
        "powerpc64" | "ppc64" | "ppc64le" => "ppc64",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        _ => return None,
    })
}

fn detect_ci_provider(get: impl Fn(&str) -> Option<OsString>) -> Option<&'static str> {
    [
        ("GITHUB_ACTIONS", "github_actions"),
        ("GITLAB_CI", "gitlab_ci"),
        ("CIRCLECI", "circleci"),
        ("TF_BUILD", "azure_pipelines"),
        ("BUILDKITE", "buildkite"),
    ]
    .into_iter()
    .find_map(|(name, provider)| {
        get(name)
            .and_then(|value| value.into_string().ok())
            .filter(|value| value.trim().eq_ignore_ascii_case("true"))
            .map(|_| provider)
    })
}

fn detect_agent_name(get: impl Fn(&str) -> Option<OsString>) -> Option<&'static str> {
    [
        (&["AIDER"][..], "aider"),
        (&["AMAZON_Q"][..], "amazon-q"),
        (&["AWS_Q_DEVELOPER"][..], "aws-q-developer"),
        (
            &["CLAUDECODE", "CLAUDE_CODE", "CLAUDE_CODE_SESSION_ID"][..],
            "claude-code",
        ),
        (&["CLINE"][..], "cline"),
        (&["CODEX", "OPENAI_CODEX", "CODEX_THREAD_ID"][..], "codex"),
        (&["COPILOT_AGENT", "GITHUB_COPILOT"][..], "github-copilot"),
        (&["CURSOR_AGENT"][..], "cursor-agent"),
        (&["GEMINI_CODE_ASSIST"][..], "gemini-code-assist"),
        (&["SRC_CODY"][..], "src-cody"),
        (&["WINDSURF_AGENT"][..], "windsurf-agent"),
    ]
    .into_iter()
    .find_map(|(markers, agent)| {
        markers
            .iter()
            .any(|marker| match *marker {
                "CLAUDE_CODE_SESSION_ID" | "CODEX_THREAD_ID" => {
                    get(marker).and_then(valid_agent_session).is_some()
                }
                _ => get(marker).is_some(),
            })
            .then_some(agent)
    })
}

fn valid_agent_session(value: OsString) -> Option<String> {
    let value = value.into_string().ok()?;
    let sanitized = sanitize_label(&value)?;
    (value == sanitized).then_some(value)
}

fn detected_agent_attributes(
    get: impl Fn(&str) -> Option<OsString>,
    resource: &Resource,
) -> Vec<KeyValue> {
    let Some(agent) = detect_agent_name(&get) else {
        return Vec::new();
    };
    let mut attributes = vec![
        KeyValue::new(CLI_AGENT_NAME, agent),
        KeyValue::new(GEN_AI_AGENT_ID, agent),
    ];
    let source = match agent {
        "claude-code" => Some("CLAUDE_CODE_SESSION_ID"),
        "codex" => Some("CODEX_THREAD_ID"),
        _ => None,
    };
    let installation = resource.iter().find_map(|(key, value)| {
        if key.as_str() != APP_INSTALLATION_ID {
            return None;
        }
        match value {
            Value::String(value) => sanitize_label(value.as_str()),
            _ => None,
        }
    });
    if let (Some(installation), Some(session)) = (
        installation,
        source.and_then(&get).and_then(valid_agent_session),
    ) {
        let mut digest = Sha256::new();
        digest.update(b"cli-otel.agent-session.v1\0");
        digest.update(agent.as_bytes());
        digest.update(b"\0");
        digest.update(installation.as_bytes());
        digest.update(b"\0");
        digest.update(session.as_bytes());
        attributes.push(KeyValue::new(
            CLI_AGENT_SESSION_ID,
            digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        ));
    }
    attributes
}

fn normalize_cli_env_prefix(cli_name: &str) -> String {
    cli_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

enum BoolEnv {
    True,
    False,
    Missing,
    Malformed,
}

fn parse_bool_os(raw: OsString) -> BoolEnv {
    let Some(text) = raw.to_str() else {
        return BoolEnv::Malformed;
    };
    let normalized = text.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "1" | "true" | "yes" | "on" => BoolEnv::True,
        "0" | "false" | "no" | "off" => BoolEnv::False,
        "" => BoolEnv::Malformed,
        _ => BoolEnv::Malformed,
    }
}

fn is_valid_executable(executable: &str) -> bool {
    sanitize_label(executable).is_some()
}

fn sanitize_key(key: &str) -> Option<String> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return None;
    }
    if key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Some(key.to_owned());
    }
    None
}

pub(crate) fn sanitize_label(input: &str) -> Option<String> {
    let value = input.trim();
    if value.is_empty() || value.len() > MAX_VALUE_BYTES {
        return None;
    }
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Some(value.to_owned());
    }
    None
}

pub(crate) fn sanitize_flag(input: &str) -> Option<String> {
    let value = input.trim();
    if !value.starts_with('-') {
        return None;
    }
    sanitize_label(value)
}

fn sanitize_flag_or_label(input: &str) -> Option<String> {
    sanitize_flag(input).or_else(|| sanitize_label(input))
}

fn sanitize_value(input: &str) -> Option<String> {
    if input.len() > MAX_VALUE_BYTES || input.contains('\n') || input.contains('\r') {
        return None;
    }
    Some(input.to_owned())
}

fn sanitize_value_kind(value: Value) -> Option<Value> {
    match value {
        Value::String(text) => sanitize_value(text.as_str()).map(Value::from),
        Value::Bool(value) => Some(Value::Bool(value)),
        Value::I64(value) => Some(Value::I64(value)),
        Value::F64(value) => Some(Value::F64(value)),
        Value::Array(array) => match array {
            Array::String(items) => {
                let mut out = Vec::new();
                for item in items.into_iter().take(MAX_ARRAY_ITEMS) {
                    let cleaned = sanitize_value(item.as_ref())?;
                    out.push(cleaned.into());
                }
                Some(Value::Array(Array::String(out)))
            }
            Array::Bool(items) => Some(Value::Array(Array::Bool(
                items.into_iter().take(MAX_ARRAY_ITEMS).collect(),
            ))),
            Array::I64(items) => Some(Value::Array(Array::I64(
                items.into_iter().take(MAX_ARRAY_ITEMS).collect(),
            ))),
            Array::F64(items) => Some(Value::Array(Array::F64(
                items.into_iter().take(MAX_ARRAY_ITEMS).collect(),
            ))),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[cfg(feature = "clap")]
    #[test]
    fn run_classifies_ok_values_with_their_own_exit_code() {
        let nonzero: Result<i32, ()> = Ok(2);
        let outcome = classify_run_result(&nonzero);
        assert_eq!(outcome.exit_code, 2);
        assert_eq!(classify_run_result(&Ok::<i32, ()>(0)).exit_code, 0);
        assert_eq!(classify_run_result(&Ok::<(), ()>(())).exit_code, 0);
        let failed = classify_run_result(&Err::<i32, _>("boom"));
        assert_eq!(failed.exit_code, 1);
        assert_eq!(failed.error_type.as_deref(), Some("error"));
    }

    fn values(entries: &[(&str, &str)]) -> HashMap<String, OsString> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), OsString::from(value)))
            .collect()
    }

    #[test]
    fn endpoint_debug_only_shows_transport_settings() {
        let mut endpoint =
            Endpoint::new(Url::parse("https://collector.example/path-marker").unwrap());
        endpoint
            .headers
            .insert("x-test", HeaderValue::from_static("value-marker"));
        let rendered = format!("{endpoint:?}");
        assert!(rendered.contains("https"));
        assert!(!rendered.contains("marker"));
    }

    #[test]
    fn consent_requires_a_successful_callback() {
        let config = Config::from_values("tool", None, false, |_| None)
            .with_endpoint(Endpoint::new(
                Url::parse("https://collector.example").unwrap(),
            ))
            .with_telemetry_enabled(true)
            .with_consent_callback(Arc::new(|_| panic!("policy unavailable")));
        assert!(!config.is_enabled());
    }

    #[cfg(unix)]
    #[test]
    fn tls_settings_require_regular_files() {
        let env = values(&[("OTEL_EXPORTER_OTLP_CERTIFICATE", "/dev/null")]);
        assert!(resolve_tls_settings_from_values(|key| env.get(key).cloned()).is_err());
    }

    #[test]
    fn env_prefix_normalizes() {
        assert_eq!(normalize_cli_env_prefix("my-cli"), "MY_CLI");
        assert_eq!(normalize_cli_env_prefix("CxCli"), "CXCLI");
    }

    #[test]
    fn bool_env_parser_rejects_invalid() {
        assert!(matches!(
            parse_bool_os(OsString::from("wat")),
            BoolEnv::Malformed
        ));
        assert!(matches!(
            parse_bool_os(OsString::from("true")),
            BoolEnv::True
        ));
        assert!(matches!(parse_bool_os(OsString::from("0")), BoolEnv::False));
    }

    #[test]
    fn key_sanitization_rejects_invalid_chars() {
        assert!(sanitize_key("cx.key").is_some());
        assert!(sanitize_key("bad key").is_none());
    }

    #[test]
    fn otlp_trace_settings_override_general_settings() {
        let env = values(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "https://collector.example/base",
            ),
            (
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "https://trace.example/v1/traces",
            ),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                "authorization=Bearer global,x-global=yes",
            ),
            (
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                "authorization=Bearer trace,x-trace=yes",
            ),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "700"),
            ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "250"),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip"),
        ]);
        let endpoint = resolve_endpoint_from_values("my_cli", |key| env.get(key).cloned())
            .expect("valid endpoint");

        assert_eq!(endpoint.url.as_str(), "https://trace.example/v1/traces");
        assert_eq!(endpoint.headers[AUTHORIZATION], "Bearer trace");
        assert_eq!(endpoint.headers["x-trace"], "yes");
        assert!(!endpoint.headers.contains_key("x-global"));
        assert_eq!(endpoint.compression, TransportCompression::Gzip);
        assert_eq!(
            resolve_timeout_from_values("my_cli", |key| env.get(key).cloned()),
            Some(Duration::from_millis(250))
        );
    }

    #[test]
    fn header_values_are_percent_decoded() {
        let headers = parse_header_env(Some("x-a=a%20b,x-b=5%,x-c = c=d ")).unwrap();
        assert_eq!(headers["x-a"], "a b");
        assert_eq!(headers["x-b"], "5%");
        assert_eq!(headers["x-c"], "c=d");
        for unsafe_value in ["x-a=1%0d%0ax-b: 2", "x-a=%C3%A9", "x-a=%FF"] {
            assert!(
                parse_header_env(Some(unsafe_value)).is_none(),
                "{unsafe_value}"
            );
        }
    }

    #[test]
    fn cleartext_is_only_for_loopback_hosts() {
        let secure = |url: &str| secure_endpoint(Endpoint::new(Url::parse(url).unwrap())).is_some();
        for url in [
            "http://localhost:4318/",
            "http://127.0.0.1/",
            "http://[::1]:4318/",
        ] {
            assert!(secure(url), "{url}");
        }
        for url in [
            "http://example.com/",
            "http://[::2]/",
            "http://10.0.0.1/",
            "http://localhost.example.com/",
        ] {
            assert!(!secure(url), "{url}");
        }
    }

    #[test]
    fn name_lookups_do_not_hold_up_the_end_of_the_runtime() {
        let start = std::time::Instant::now();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let addresses = runtime
            .block_on(look_up_on_thread(|| "127.0.0.1:1".to_socket_addrs()))
            .unwrap();
        assert_eq!(addresses.count(), 1);
        let result = runtime.block_on(async {
            let lookup = look_up_on_thread(|| {
                std::thread::sleep(Duration::from_secs(10));
                "127.0.0.1:1".to_socket_addrs()
            });
            tokio::time::timeout(Duration::from_millis(50), lookup).await
        });
        assert!(result.is_err());
        drop(runtime);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(all(feature = "background-export", feature = "reqwest-middleware"))]
    #[tokio::test]
    async fn http_spans_keep_their_fields_after_the_first_256() {
        use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
        use prost::Message;

        let endpoint = Endpoint::new(Url::parse("http://127.0.0.1:1/v1/traces").unwrap());
        let session = CommandSession::start(
            Config::from_values("mycli", None, false, |_| None)
                .with_endpoint(endpoint)
                .with_telemetry_enabled(true),
        );
        let request = || vec![KeyValue::new("http.request.method", "GET")];
        session
            .in_context(async {
                for _ in 0..300 {
                    let mut span = start_child_span("GET", SpanKind::Client, request).unwrap();
                    register_http_span(span.span_context().span_id());
                    span.end();
                }
            })
            .await;
        let http_spans = session.session.as_ref().unwrap().http_spans.clone();
        assert_eq!(http_spans.lock().unwrap().len(), MAX_SPANS);
        let payload = session
            .prepare_background(Outcome::completed(0))
            .await
            .unwrap();
        let traces = ExportTraceServiceRequest::decode(payload.as_slice()).unwrap();
        let spans = &traces.resource_spans[0].scope_spans[0].spans;
        assert_eq!(spans.len(), MAX_SPANS);
        for span in spans.iter().filter(|span| span.name == "GET") {
            assert_eq!(span.attributes.len(), 1);
        }
    }

    #[test]
    fn general_otlp_endpoint_does_not_receive_cli_api_key() {
        let env = values(&[
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "https://collector.example/base/",
            ),
            ("MY_CLI_OTLP_API_KEY", "secret"),
        ]);
        let endpoint = resolve_endpoint_from_values("MY_CLI", |key| env.get(key).cloned())
            .expect("valid endpoint");

        assert_eq!(
            endpoint.url.as_str(),
            "https://collector.example/base/v1/traces"
        );
        assert!(!endpoint.headers.contains_key(AUTHORIZATION));
    }

    #[test]
    fn scoped_configuration_ignores_generic_transport_settings() {
        let env = values(&[
            ("TOOL_TELEMETRY", "1"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://unrelated.example"),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                "authorization=Bearer unrelated",
            ),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip"),
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/nonexistent/ca.pem"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "99999"),
        ]);
        let config = Config::from_values(
            "tool",
            Some(("https://owned.example/v1/traces", "built-in-key")),
            true,
            |key| env.get(key).cloned(),
        );
        assert!(config.is_enabled());
        let endpoint = resolve_endpoint(&config).unwrap();
        assert_eq!(endpoint.url.as_str(), "https://owned.example/v1/traces");
        assert_eq!(endpoint.headers[AUTHORIZATION], "Bearer built-in-key");
        assert_eq!(endpoint.compression, TransportCompression::None);
        assert_eq!(config.timeout, DEFAULT_TIMEOUT);
    }

    #[test]
    fn scoped_endpoint_override_does_not_inherit_default_key() {
        let default = Some(("https://owned.example/v1/traces", "built-in-key"));
        let env = values(&[("TOOL_OTLP_ENDPOINT", "https://other.example/v1/traces")]);
        let endpoint =
            resolve_scoped_endpoint("TOOL", default, |key| env.get(key).cloned()).unwrap();
        assert_eq!(endpoint.url.host_str(), Some("other.example"));
        assert!(!endpoint.headers.contains_key(AUTHORIZATION));
        let env = values(&[
            ("TOOL_OTLP_ENDPOINT", "https://other.example/v1/traces"),
            ("TOOL_OTLP_API_KEY", "explicit-key"),
        ]);
        let endpoint =
            resolve_scoped_endpoint("TOOL", default, |key| env.get(key).cloned()).unwrap();
        assert_eq!(endpoint.headers[AUTHORIZATION], "Bearer explicit-key");
        let env = values(&[
            ("TOOL_OTLP_ENDPOINT", "http://127.0.0.1:8080/v1/traces"),
            ("TOOL_OTLP_API_KEY", "explicit-key"),
        ]);
        let endpoint =
            resolve_scoped_endpoint("TOOL", default, |key| env.get(key).cloned()).unwrap();
        assert!(!endpoint.headers.contains_key(AUTHORIZATION));
        let env = values(&[("TOOL_OTLP_ENDPOINT", "http://remote.example/v1/traces")]);
        assert!(resolve_scoped_endpoint("TOOL", default, |key| env.get(key).cloned()).is_none());
        assert!(resolve_scoped_endpoint("TOOL", None, |_| None).is_none());
    }

    #[test]
    fn scoped_configuration_is_opt_in_and_respects_opt_out() {
        let default = Some(("https://owned.example/v1/traces", "key"));
        for (pairs, enabled) in [
            (vec![], false),
            (vec![("TOOL_TELEMETRY", "1")], true),
            (vec![("TOOL_TELEMETRY", "1"), ("DO_NOT_TRACK", "1")], false),
            (vec![("TOOL_TELEMETRY", "0")], false),
        ] {
            let env = values(&pairs);
            let config = Config::from_values("tool", default, true, |key| env.get(key).cloned());
            assert_eq!(config.is_enabled(), enabled);
        }
    }

    #[test]
    fn standard_otlp_tls_files_are_loaded_and_client_identity_requires_both_files() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("cli-otel-tls-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        let client_certificate = dir.join("client.pem");
        let client_key = dir.join("client-key.pem");
        std::fs::write(&ca, b"ca-bytes").unwrap();
        std::fs::write(&client_certificate, b"certificate-bytes").unwrap();
        std::fs::write(&client_key, b"key-bytes").unwrap();

        let env = values(&[
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", ca.to_str().unwrap()),
            (
                "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
                client_certificate.to_str().unwrap(),
            ),
            (
                "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
                client_key.to_str().unwrap(),
            ),
        ]);
        let settings = resolve_tls_settings_from_values(|key| env.get(key).cloned()).unwrap();
        assert_eq!(settings.root_certificate.as_deref(), Some(&b"ca-bytes"[..]));
        assert_eq!(
            settings.client_identity.as_deref(),
            Some(&b"certificate-bytes\nkey-bytes"[..])
        );

        let incomplete = values(&[(
            "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
            client_certificate.to_str().unwrap(),
        )]);
        assert!(resolve_tls_settings_from_values(|key| incomplete.get(key).cloned()).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_endpoint_disables_export() {
        assert!(resolve_endpoint_from_values("tool", |_| None).is_none());
    }

    #[cfg(feature = "clap")]
    #[test]
    fn failed_parse_extracts_only_unambiguous_known_commands() {
        use clap::{Arg, ArgAction, Command};
        let command = Command::new("tool")
            .arg(Arg::new("profile").long("profile").short('p').global(true))
            .arg(
                Arg::new("verbose")
                    .long("verbose")
                    .action(ArgAction::SetTrue),
            )
            .arg(Arg::new("many").long("many").num_args(1..))
            .subcommand(Command::new("init").visible_alias("setup"))
            .subcommand(Command::new("logs").subcommand(Command::new("query")));
        for (args, expected) in [
            (vec!["tool", "init", "--help"], vec!["init"]),
            (vec!["tool", "init", "--bogus"], vec!["init"]),
            (vec!["tool", "setup", "--bogus"], vec!["init"]),
            (
                vec!["tool", "logs", "query", "--help"],
                vec!["logs", "query"],
            ),
            (
                vec!["tool", "--profile", "private-sentinel", "init", "--help"],
                vec!["init"],
            ),
            (
                vec!["tool", "--profile=private-sentinel", "init", "--help"],
                vec!["init"],
            ),
            (vec!["tool", "-p", "init", "logs", "--bogus"], vec!["logs"]),
            (vec!["tool", "--verbose", "init", "--bogus"], vec!["init"]),
            (
                vec!["tool", "--many", "private-sentinel", "init", "--help"],
                vec![],
            ),
            (vec!["tool", "--unknown", "init", "--help"], vec![]),
            (
                vec!["tool", "unknown-private-sentinel", "init", "--help"],
                vec![],
            ),
            (vec!["tool", "--", "init", "--help"], vec![]),
        ] {
            let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let mut built = command.clone();
            assert!(built
                .try_get_matches_from_mut(args.iter().cloned())
                .is_err());
            assert_eq!(safe_command_path(&built, &args), expected);
        }
        let mut positional = Command::new("tool")
            .arg(Arg::new("private"))
            .subcommand(Command::new("init"));
        let args: Vec<OsString> = ["tool", "init", "--bad"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let _ = positional.try_get_matches_from_mut(args.iter().cloned());
        assert!(safe_command_path(&positional, &args).is_empty());
    }

    #[cfg(feature = "clap")]
    #[test]
    fn parse_outcome_distinguishes_help_version_and_invalid_input() {
        for (arg, exit, category) in [
            ("--help", 0, None),
            ("--version", 0, None),
            ("--unknown", 2, Some("argument_parse")),
        ] {
            let error = clap::Command::new("tool")
                .version("1.0")
                .try_get_matches_from(["tool", arg])
                .unwrap_err();
            let outcome = Outcome::from_parse_error(&error);
            assert_eq!(outcome.exit_code, exit);
            assert_eq!(outcome.error_type.as_deref(), category);
        }
    }

    #[test]
    fn caller_installation_fields_are_resources_and_obey_allowlist() {
        let config = Config::from_env("tool")
            .with_installation_id("00000000-0000-4000-8000-000000000001")
            .with_installation_method("brew")
            .with_allowlist(Arc::new(|scope, key, _| {
                scope != FieldScope::Resource || key != APP_INSTALLATION_ID
            }));
        let session = TelemetrySession::new(&config, "tool".into()).unwrap();
        let values: Vec<_> = session.resource.iter().collect();
        assert!(!values
            .iter()
            .any(|(key, _)| key.as_str() == APP_INSTALLATION_ID));
        assert!(values
            .iter()
            .any(|(key, value)| key.as_str() == CLI_INSTALLATION_METHOD
                && **value == Value::from("brew")));
        let unsafe_config = Config::from_env("tool").with_installation_method("sensitive value");
        assert!(!unsafe_config
            .resource_attributes
            .iter()
            .any(|kv| kv.key.as_str() == CLI_INSTALLATION_METHOD));
    }

    #[test]
    fn agent_sessions_are_hashed_per_installation_and_agent() {
        let resource = |id: &str| {
            Resource::builder_empty()
                .with_attributes([KeyValue::new(APP_INSTALLATION_ID, id.to_owned())])
                .build()
        };
        let hash = |vars: &[(&str, &str)], id: &str| {
            let env = values(vars);
            let attrs = detected_agent_attributes(|key| env.get(key).cloned(), &resource(id));
            attrs
                .into_iter()
                .find(|kv| kv.key.as_str() == CLI_AGENT_SESSION_ID)
                .map(|kv| kv.value.to_string())
        };
        let codex = [("CODEX_THREAD_ID", "thread-secret-123")];
        let claude = [("CLAUDE_CODE_SESSION_ID", "thread-secret-123")];
        let a = hash(&codex, "install-a").unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(Some(a.clone()), hash(&codex, "install-a"));
        assert_ne!(Some(a.clone()), hash(&codex, "install-b"));
        assert_ne!(
            Some(a.clone()),
            hash(&[("CODEX_THREAD_ID", "different")], "install-a")
        );
        assert_ne!(Some(a), hash(&claude, "install-a"));
        assert_eq!(
            detect_agent_name(|key| values(&codex).get(key).cloned()),
            Some("codex")
        );
        assert_eq!(
            detect_agent_name(|key| values(&claude).get(key).cloned()),
            Some("claude-code")
        );
        for invalid in ["", " leading", "line\nbreak", "a/b"] {
            assert!(hash(&[("CODEX_THREAD_ID", invalid)], "install-a").is_none());
        }
        assert!(hash(
            &[("CODEX_THREAD_ID", &"x".repeat(MAX_VALUE_BYTES + 1))],
            "install-a"
        )
        .is_none());
        let env = values(&codex);
        assert!(detected_agent_attributes(
            |key| env.get(key).cloned(),
            &Resource::builder_empty().build()
        )
        .iter()
        .all(|kv| kv.key.as_str() != CLI_AGENT_SESSION_ID));
        let filtered = Config::from_env("tool")
            .with_installation_id("install-a")
            .with_allowlist(Arc::new(|scope, key, _| {
                scope != FieldScope::Resource || key != APP_INSTALLATION_ID
            }));
        let session = TelemetrySession::new(&filtered, "tool".into()).unwrap();
        assert!(
            detected_agent_attributes(|key| env.get(key).cloned(), &session.resource)
                .iter()
                .all(|kv| kv.key.as_str() != CLI_AGENT_SESSION_ID)
        );
        let denied = Config::from_env("tool")
            .with_allowlist(Arc::new(|_, key, _| key != CLI_AGENT_SESSION_ID));
        assert!(filter_agent_session_attribute(
            &denied,
            KeyValue::new(CLI_AGENT_SESSION_ID, "a".repeat(64))
        )
        .is_none());
        assert!(filter_agent_session_attribute(
            &Config::from_env("tool"),
            KeyValue::new(CLI_AGENT_SESSION_ID, "raw-secret")
        )
        .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_agent_session_is_ignored() {
        use std::os::unix::ffi::OsStringExt;
        assert!(valid_agent_session(OsString::from_vec(vec![0xff])).is_none());
    }

    #[test]
    fn error_categories_are_fixed_and_fall_back_safely() {
        let config = Config::from_env("tool").with_error_categories(&["auth", "no_profile"]);
        for (input, expected) in [
            (Some("auth"), "auth"),
            (Some("no_profile"), "no_profile"),
            (Some("argument_parse"), "argument_parse"),
            (Some("error"), "error"),
            (Some("unknown"), "error"),
            (Some("private message"), "error"),
            (None, "error"),
        ] {
            assert_eq!(bounded_error_category(&config, input), expected);
        }
        let denied = config.with_allowlist(Arc::new(|_, key, _| key != ERROR_TYPE));
        assert!(filter_kv(
            &denied,
            FieldScope::Command,
            KeyValue::new(ERROR_TYPE, "auth")
        )
        .is_none());
    }

    #[test]
    fn shared_authentication_attribute_names_are_stable() {
        assert_eq!(CLI_AUTH_METHOD, "cli.auth.method");
        assert_eq!(CLI_CREDENTIAL_STORAGE, "cli.credential.storage");
    }

    #[test]
    fn registered_command_attribute_enforces_values_and_restrictive_allowlist() {
        let config = Config::from_env("tool")
            .with_bounded_command_attribute("app.example", &["safe", "other"]);
        assert!(
            filter_registered_command_attribute(&config, KeyValue::new("app.example", "safe"))
                .is_some()
        );
        assert!(filter_registered_command_attribute(
            &config,
            KeyValue::new("app.example", "private")
        )
        .is_none());
        assert!(
            filter_registered_command_attribute(&config, KeyValue::new("app.other", "safe"))
                .is_none()
        );
        let array = |values: Vec<&str>| {
            KeyValue::new(
                "app.example",
                Value::Array(Array::String(
                    values
                        .into_iter()
                        .map(|value| value.to_owned().into())
                        .collect(),
                )),
            )
        };
        assert!(
            filter_registered_command_attribute(&config, array(vec!["safe", "other"])).is_some()
        );
        assert!(
            filter_registered_command_attribute(&config, array(vec!["safe", "private"])).is_none()
        );
        assert!(filter_registered_command_attribute(&config, array(vec![])).is_none());
        assert!(filter_registered_command_attribute(
            &config,
            array(vec!["safe"; MAX_ARRAY_ITEMS + 1])
        )
        .is_none());
        assert!(
            filter_registered_command_attribute(&config, KeyValue::new("app.example", 42))
                .is_none()
        );
        let denied = config.with_allowlist(Arc::new(|_, _, _| false));
        assert!(filter_registered_command_attribute(&denied, array(vec!["safe"])).is_none());
        assert!(
            filter_registered_command_attribute(&denied, KeyValue::new("app.example", "safe"))
                .is_none()
        );
    }

    #[test]
    fn identity_keys_are_reserved_from_generic_resource_and_extension_filters() {
        for config in [
            Config::from_env("tool"),
            Config::from_env("tool").with_allowlist(Arc::new(|_, _, _| true)),
        ] {
            for key in [CLI_ACCOUNT_ID, CLI_USER_ID, CLI_ACCOUNT_USER_ID] {
                for scope in [
                    FieldScope::Resource,
                    FieldScope::Extension,
                    FieldScope::Command,
                ] {
                    assert!(
                        filter_kv(&config, scope, KeyValue::new(key, "private-sentinel")).is_none()
                    );
                }
            }
            let valid = KeyValue::new(
                CLI_ACCOUNT_ID,
                Value::Array(Array::String(vec!["42".into()])),
            );
            assert!(filter_identifier_attribute(&config, valid).is_some());
        }
    }

    #[test]
    fn allowlist_applies_to_library_resource_fields() {
        let config =
            Config::from_env("tool").with_allowlist(Arc::new(|_, key, _| key == SERVICE_NAME));
        let session = TelemetrySession::new(&config, "tool".to_owned()).unwrap();
        let keys: Vec<_> = session
            .resource
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(keys, vec![SERVICE_NAME]);
    }

    #[cfg(feature = "coralogix")]
    #[test]
    fn coralogix_helper_sets_routing_attributes_and_headers() {
        let config = Config::from_env("tool").with_coralogix_application("cli", "usage");
        assert_eq!(
            config.endpoint_headers["cx-integration-agent"],
            "cx-cli-otel-rust"
        );
        assert_eq!(
            config.endpoint_headers["cx-integration-agent-version"],
            format!("v{}", VERSION)
        );
        assert_eq!(
            config.endpoint_headers["cx-source-integration-type"],
            "cx-cli"
        );
        assert_eq!(
            config.endpoint_headers.get("cx-application-name").unwrap(),
            "cli"
        );
        assert_eq!(
            config.endpoint_headers.get("cx-subsystem-name").unwrap(),
            "usage"
        );
        assert!(config
            .resource_attributes
            .iter()
            .any(|kv| kv.key.as_str() == "cx.application.name" && kv.value == Value::from("cli")));
    }

    #[test]
    fn remote_cleartext_otlp_endpoints_are_rejected() {
        for raw in [
            "http://collector.example/v1/traces",
            "http://192.0.2.1/v1/traces",
            "http://user:password@localhost/v1/traces",
        ] {
            let env = values(&[("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raw)]);
            assert!(resolve_endpoint_from_values("tool", |key| env.get(key).cloned()).is_none());
        }

        let endpoint = Endpoint::new(Url::parse("http://collector.example/v1/traces").unwrap());
        let config = Config::from_env("tool").with_endpoint(endpoint);
        assert!(resolve_endpoint(&config).is_none());
    }

    #[test]
    fn loopback_http_is_allowed_but_credentials_are_removed() {
        let env = values(&[
            (
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "http://127.0.0.1:4318/v1/traces",
            ),
            (
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                "authorization=Bearer secret,api-key=secret,x-local=yes",
            ),
        ]);
        let endpoint = resolve_endpoint_from_values("tool", |key| env.get(key).cloned())
            .expect("loopback collector is allowed");

        assert!(!endpoint.headers.contains_key(AUTHORIZATION));
        assert!(!endpoint.headers.contains_key("api-key"));
        assert_eq!(endpoint.headers["x-local"], "yes");
    }

    #[test]
    fn application_endpoint_headers_are_added_before_transport_security_checks() {
        let endpoint = Endpoint::new(Url::parse("http://localhost:4318/v1/traces").unwrap());
        let headers = parse_header_env(Some("x-app-name=example,api-key=secret")).unwrap();
        let config = Config::from_env("tool")
            .with_endpoint(endpoint)
            .with_endpoint_headers(headers);
        let endpoint = resolve_endpoint(&config).expect("loopback endpoint");

        assert_eq!(endpoint.headers["x-app-name"], "example");
        assert!(!endpoint.headers.contains_key("api-key"));
    }

    #[test]
    fn unsupported_protocol_and_malformed_headers_fail_closed() {
        let env = values(&[
            (
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "https://collector.example/v1/traces",
            ),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
        ]);
        assert!(resolve_endpoint_from_values("tool", |key| env.get(key).cloned()).is_none());

        let env = values(&[
            (
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "https://collector.example/v1/traces",
            ),
            ("OTEL_EXPORTER_OTLP_HEADERS", "not-a-header"),
        ]);
        assert!(resolve_endpoint_from_values("tool", |key| env.get(key).cloned()).is_none());
    }

    #[test]
    fn telemetry_is_opt_in_and_service_version_never_uses_library_version() {
        let mut config = Config::from_env("test-cli");
        config.env_consent = ConsentSource::ImplicitDefault;
        config.enabled_by_default = false;
        config.consent_callback = None;
        assert!(!preflight(&config));

        config.enabled_by_default = true;
        assert!(!preflight(&config));
        config.endpoint = Some(Endpoint::new(
            Url::parse("http://127.0.0.1:4318/v1/traces").unwrap(),
        ));
        assert!(preflight(&config));
        config.env_consent = ConsentSource::ExplicitOptOut;
        assert!(!preflight(&config));

        let no_version = HashMap::<String, OsString>::new();
        assert_eq!(
            resolve_service_version("MY_CLI", |key| no_version.get(key).cloned()),
            "unknown"
        );
        let version = values(&[("MY_CLI_VERSION", "3.2.1")]);
        assert_eq!(
            resolve_service_version("MY_CLI", |key| version.get(key).cloned()),
            "3.2.1"
        );
    }

    #[test]
    fn standard_sdk_disable_and_exporter_selection_respect_opt_out() {
        let sdk_disabled = values(&[("OTEL_SDK_DISABLED", "true")]);
        assert_eq!(
            resolve_env_consent_from_values("TOOL", |key| sdk_disabled.get(key).cloned()),
            ConsentSource::ExplicitOptOut
        );
        let no_exporter = values(&[("OTEL_TRACES_EXPORTER", "none")]);
        assert_eq!(
            resolve_env_consent_from_values("TOOL", |key| no_exporter.get(key).cloned()),
            ConsentSource::ExplicitOptOut
        );
    }

    #[test]
    fn host_and_caller_detection_uses_generic_attributes() {
        let resource = generic_resource_attributes();
        assert!(resource
            .iter()
            .any(|attribute| attribute.key.as_str() == OS_TYPE));
        assert!(resource
            .iter()
            .all(|attribute| attribute.key.as_str() != OS_VERSION));
        assert!(resource
            .iter()
            .any(|attribute| attribute.key.as_str() == HOST_ARCH));
        assert!(resource
            .iter()
            .all(|attribute| !attribute.key.as_str().starts_with("cx.")));
        assert_eq!(architecture_name("x86_64"), Some("amd64"));
        assert_eq!(architecture_name("unknown"), None);

        let ci = values(&[("GITHUB_ACTIONS", "true"), ("BUILDKITE", "true")]);
        assert_eq!(
            detect_ci_provider(|key| ci.get(key).cloned()),
            Some("github_actions")
        );
        let ci_false = values(&[("GITHUB_ACTIONS", "false")]);
        assert_eq!(detect_ci_provider(|key| ci_false.get(key).cloned()), None);

        let agent = values(&[("CURSOR_AGENT", "1")]);
        let attributes = detected_agent_attributes(
            |key| agent.get(key).cloned(),
            &Resource::builder_empty().build(),
        );
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].key.as_str(), CLI_AGENT_NAME);
        assert_eq!(attributes[0].value.as_str(), "cursor-agent");
        assert_eq!(attributes[1].key.as_str(), GEN_AI_AGENT_ID);
        assert_eq!(attributes[1].value.as_str(), "cursor-agent");
    }
}
