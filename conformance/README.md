# Conformance scenarios

Every cli-otel SDK should send the same telemetry for the same command. `scenarios.json` has the
scenarios with their complete expected payloads and exit codes. `run.py` starts the demo CLI in
[src/main.rs](src/main.rs) for each scenario, with a collector and a website of its own, and
compares every field that arrives, and the exit code of the process.

The demo CLI is built with the crate in this checkout:

```bash
python3 -m pip install -r conformance/requirements.txt  # In a virtual environment.
cargo build --release --manifest-path conformance/Cargo.toml
python3 conformance/run.py --usage-exit-code 2 conformance/target/release/conformance
```

## Recording

The expected payloads were recorded from this demo CLI with cli-otel 0.2.1. To record scenarios
again after a deliberate change, select them with `--only`, which takes a part of their names:

```bash
python3 conformance/run.py --usage-exit-code 2 --only "child spans: details" --record \
  conformance/target/release/conformance
```

Where the crate had a defect, the scenario has what OpenTelemetry specifies or what the other SDKs
do instead, and `rust_differs` says why. `--record` refuses those scenarios, so a defect cannot
become the expectation. Remove `rust_differs` once the crate is fixed.

## Shared files

`run.py`, `collector.py` and `scenarios.json` are the same in the repositories of the Rust, Python,
Node.js, Go and C++ SDKs, and these copies are the reference. If you change one, update its checksum
and copy both to the other four:

```bash
cd conformance && sha256sum run.py collector.py scenarios.json > shared.sha256
```

CI fails if the files differ from `shared.sha256`. The CI of the other SDKs compares their
`shared.sha256` with the one on master here and warns if they differ.
