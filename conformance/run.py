#!/usr/bin/env python3
# Copyright 2026 Coralogix Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Runs the demo CLI of an SDK through every scenario and compares what a collector received."""

import argparse
import json
import os
import platform
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from collector import Collector, attributes, value

SCENARIOS = Path(__file__).parent / "scenarios.json"
# Added by HTTP clients.
IGNORED_HEADERS = {
    "accept",
    "accept-encoding",
    "accept-language",
    "connection",
    "content-length",
    "host",
    "sec-fetch-mode",
    "user-agent",
}

# The scenarios were recorded on Linux, on an x86-64 machine.
ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
MACHINE = platform.machine().lower()
PLATFORM = {
    ("os.type", platform.system().lower()): "linux",
    ("host.arch", ARCHITECTURES.get(MACHINE, MACHINE)): "amd64",
}


class Website(BaseHTTPRequestHandler):
    """What the `http` command sends requests to."""

    def respond(self):
        path = self.path.partition("?")[0]
        if path == "/slow":
            time.sleep(0.4)
        status = int(path[1:4]) if path[1:4].isdigit() else 200
        try:
            self.send_response(status)
            self.send_header("content-length", "8" if path.endswith("broken") else "4")
            self.end_headers()
            self.wfile.write(b"body")
        except OSError:
            pass  # The client gave up.

    do_GET = do_POST = do_PURGE = respond

    def log_message(self, *_):
        pass


def unusual(**fields):
    """The fields that are not empty, zero or None."""
    return {name: field for name, field in fields.items() if field}


def fixed(unix_nanos):
    """The time if the application chose it, or None if it is that of the run."""
    return unix_nanos if abs(unix_nanos - time.time_ns()) > 3600e9 else None


def describe_event(event):
    return {
        "name": event.name,
        "attributes": attributes(event.attributes),
        **unusual(time=fixed(event.time_unix_nano), dropped=event.dropped_attributes_count),
    }


def describe_link(link, span, names):
    return {
        "trace": "same" if link.trace_id == span.trace_id else link.trace_id.hex(),
        "span": names.get(link.span_id, link.span_id.hex()),
        "flags": link.flags,
        "attributes": attributes(link.attributes),
        **unusual(state=link.trace_state, dropped=link.dropped_attributes_count),
    }


def describe_span(span, names, pid):
    assert 1e18 < span.start_time_unix_nano <= span.end_time_unix_nano
    assert len(span.trace_id) == 16 and len(span.span_id) == 8
    fields = attributes(span.attributes)
    if fields.get("process.pid") == pid:
        fields["process.pid"] = "PID"
    if "server.port" in fields:
        fields["server.port"] = "PORT"
    return {
        "name": span.name,
        "kind": span.kind,
        "parent": names.get(span.parent_span_id, "unknown") if span.parent_span_id else None,
        "flags": span.flags,
        "status": [span.status.code, span.status.message],
        "attributes": dict(sorted(fields.items())),
        "events": [describe_event(event) for event in span.events],
        **unusual(
            links=[describe_link(link, span, names) for link in span.links],
            end=fixed(span.end_time_unix_nano),
            dropped_attributes=span.dropped_attributes_count,
            dropped_events=span.dropped_events_count,
            dropped_links=span.dropped_links_count,
        ),
    }


def describe(request, root, pid):
    headers = {k: v for k, v in sorted(request.headers.items()) if k not in IGNORED_HEADERS}
    for name in ("cx-integration-agent", "cx-integration-agent-version"):
        if name in headers:
            headers[name] = "LIBRARY"
    result = {
        "path": request.path,
        "headers": headers,
        "resource": {
            key: PLATFORM.get((key, str(field)), field)
            for key, field in sorted(request.resource.items())
        },
    }
    if request.is_trace:
        names = {span.span_id: span.name for span in request.spans}
        result["spans"] = [describe_span(span, names, pid) for span in request.spans]
        assert len({span.trace_id for span in request.spans}) == 1
    else:
        result["logs"] = [
            {
                "severity": [log.severity_number, log.severity_text],
                "body": value(log.body),
                "flags": log.flags,
                "same_ids_as_command": (log.trace_id, log.span_id) == root,
                "attributes": dict(sorted(attributes(log.attributes).items())),
            }
            for log in request.logs
        ]
    scope = request.group[1].scope
    assert scope.name == "cli-otel" and scope.version
    return result


def run(command, scenario):
    website = ThreadingHTTPServer(("127.0.0.1", 0), Website)
    website.daemon_threads = True
    threading.Thread(target=website.serve_forever, args=(0.02,), daemon=True).start()
    with Collector() as collector:
        env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT") if name in os.environ}
        env |= {
            "APP_OPTIONS": ",".join(scenario.get("options", [])),
            "APP_URL": collector.url + "/v1/traces",
            "APP_WEBSITE": f"http://127.0.0.1:{website.server_port}",
        }
        env |= {k: v.replace("URL", collector.url) for k, v in scenario["env"].items()}
        with subprocess.Popen(
            [*command, *scenario["args"]],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                code = process.wait(timeout=20)
            finally:
                process.kill()  # Without it, a CLI that hangs would never end this block.
    website.shutdown()
    website.server_close()
    requests = sorted(collector.requests, key=lambda request: request.path, reverse=True)
    if collector.malformed:
        return code, "malformed"
    root = next(((s.trace_id, s.span_id) for s in collector.spans if not s.parent_span_id), None)
    result = [describe(request, root, process.pid) for request in requests]
    for record in [r for request in result for r in request.get("spans", request.get("logs"))]:
        fields = record["attributes"]
        if "process.exit.code" in fields:
            sent = fields["process.exit.code"]
            assert sent == code, f"the exit code is {code}, not {sent}"
            if fields.get("error.type") == "argument_parse":  # Each CLI framework has its own.
                fields["process.exit.code"] = "USAGE"
    return code, result


def run_or_explain(command, scenario):
    """The exit code and what was sent, or why the run failed."""
    try:
        return run(command, scenario)
    except (AssertionError, subprocess.TimeoutExpired) as error:
        return None, f"{type(error).__name__}: {error}"


def differences(expected, actual, where=""):
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(expected.keys() | actual.keys()):
            yield from differences(
                expected.get(key, "(absent)"), actual.get(key, "(absent)"), f"{where}/{key}"
            )
    elif isinstance(expected, list) and isinstance(actual, list) and len(expected) == len(actual):
        for i, (left, right) in enumerate(zip(expected, actual)):
            yield from differences(left, right, f"{where}/{i}")
    elif expected != actual or type(expected) is not type(actual):
        yield f"  {where}: expected {json.dumps(expected)}, got {json.dumps(actual)}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("command", nargs="+", help="the demo CLI, such as `node app.js`")
    parser.add_argument("--only", default="", help="run scenarios whose name contains this")
    parser.add_argument("--record", action="store_true", help="save what the SDK does as expected")
    parser.add_argument(
        "--usage-exit-code",
        action="append",
        type=int,
        required=True,
        metavar="CODE",
        help="an exit code of the CLI framework for usage errors, such as 2 for clap; repeatable",
    )
    options = parser.parse_args()

    scenarios = json.loads(SCENARIOS.read_text())
    selected = [s for s in scenarios if options.only in s["name"]]
    if options.record and (differ := [s["name"] for s in selected if "rust_differs" in s]):
        # Their expectations are what the SDKs should do, not what Rust did.
        parser.error(
            "these scenarios have rust_differs and are not recorded; narrow --only:\n  "
            + "\n  ".join(differ)
        )
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda s: run_or_explain(options.command, s), selected))
    if options.record:
        if errors := [result for _, result in results if isinstance(result, str)]:
            parser.error(errors[0])
        for scenario, (code, result) in zip(selected, results):
            # "USAGE" stands for the exit code of each CLI framework.
            scenario["exit"] = "USAGE" if code in options.usage_exit_code else code
            scenario["expected"] = result
            scenario |= {"expected": scenario.pop("expected")}  # Keep it last.
        lines = ",\n".join(json.dumps(scenario) for scenario in scenarios)
        SCENARIOS.write_text(f"[\n{lines}\n]\n")
        return 0

    failed = 0
    for scenario, (code, result) in zip(selected, results):
        found = list(differences(scenario["expected"], result))
        if scenario["exit"] == "USAGE":
            exit_matches = code in options.usage_exit_code
        else:
            exit_matches = code == scenario["exit"]
        if code is not None and not exit_matches:
            found.insert(0, f"  exit code: expected {scenario['exit']}, got {code}")
        if found:
            failed += 1
            print(scenario["name"])
            print("\n".join(found))
    print(f"{len(selected) - failed} of {len(selected)} scenarios match")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
