# Changelog

## Unreleased

- Connect directly to loopback collectors over HTTP and HTTPS.
- Report transport status in debug output and keep diagnostics best effort.
- Require regular files for TLS settings and a successful result from consent callbacks.
- A slow name lookup no longer holds up the end of the process after the timeout.
- Ignore `OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT` and similar variables, which removed required fields.
- Accept `http://[::1]` as a loopback endpoint.
- Export with `OTEL_EXPORTER_OTLP_COMPRESSION=none`, and no longer compress the body for an endpoint set in code without
  declaring it.
- Support gzip in `export_background`.
- Percent-decode the values of `OTEL_EXPORTER_OTLP_HEADERS`.
- Keep the fields of HTTP spans after the first 256.
- Send each attribute key once, with its last value.

## 0.2.1

- Add Coralogix integration identification headers for trace and failure-log exports when Coralogix routing is configured.
- Expose the library version as `cli_otel::VERSION`.

## 0.2.0

First public release.
