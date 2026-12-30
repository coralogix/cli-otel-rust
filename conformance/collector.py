# Copyright 2026 Coralogix Ltd.
# SPDX-License-Identifier: Apache-2.0
"""A local OTLP collector that decodes payloads with the official protocol definitions."""

import gzip
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest


class Request:
    """An export request."""

    def __init__(self, path, headers, body):
        self.path = path
        self.headers = {name.lower(): value for name, value in headers.items()}
        self.raw = gzip.decompress(body) if self.headers.get("content-encoding") == "gzip" else body
        message = (
            ExportLogsServiceRequest() if path.endswith("/logs") else ExportTraceServiceRequest()
        )
        message.ParseFromString(self.raw)
        self.message = message

    @property
    def is_trace(self):
        return isinstance(self.message, ExportTraceServiceRequest)

    @property
    def group(self):
        """The spans or logs, which this library sends with one resource and scope."""
        (resource,) = self.message.resource_spans if self.is_trace else self.message.resource_logs
        (group,) = resource.scope_spans if self.is_trace else resource.scope_logs
        return resource, group

    @property
    def spans(self):
        return list(self.group[1].spans) if self.is_trace else []

    @property
    def logs(self):
        return [] if self.is_trace else list(self.group[1].log_records)

    @property
    def resource(self):
        return attributes(self.group[0].resource.attributes)


class Collector:
    """Receives exports on a free local port. Use it as a context manager."""

    def __init__(self, status=200, delay=0, ssl_context=None):
        self.requests = []
        self.malformed = 0
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                try:
                    collector.requests.append(Request(self.path, self.headers, body))
                except Exception:  # Bad gzip or protobuf: an export was attempted.
                    collector.malformed += 1
                time.sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("location", "/elsewhere")
                    self.send_header("content-length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")
                except OSError:
                    pass  # The client gave up.

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_: None  # Clients may disconnect at any time.
        scheme = "http"
        if ssl_context:
            scheme = "https"
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()

    @property
    def spans(self):
        return [span for request in self.requests for span in request.spans]


def value(any_value):
    kind = any_value.WhichOneof("value")
    if kind == "array_value":
        return [value(item) for item in any_value.array_value.values]
    return getattr(any_value, kind)


def attributes(pairs):
    result = {pair.key: value(pair.value) for pair in pairs}
    assert len(result) == len(pairs), "an attribute is sent twice"
    return result
