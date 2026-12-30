# Contributing to cli-otel

Contributions are welcome. Open an issue describing the change before starting larger work.

## Before opening a pull request

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo deny check licenses
```

## Rules

- Never export argument values, error messages, credentials or other user content.
  New attributes must be bounded and pass the allowlist.
- Keep the public API and the telemetry schema (`SCHEMA.md`) stable within a minor version;
  document changes in `CHANGELOG.md`.
- Every cli-otel SDK must send the same telemetry. CI runs the shared
  [conformance](conformance/README.md) scenarios. When a payload changes on purpose, record the
  affected scenarios again and copy the shared files to the other SDKs.
- Add a conformance scenario only for what every SDK must send the same way: a field in
  `SCHEMA.md`, a privacy or opt-out rule, or a case where SDKs behaved differently. Test everything
  else, such as parsing edge cases, transport details and framework behavior, in this SDK's tests.
- External contributors must sign the Contributor License Agreement when prompted on the PR.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Releasing

Bump `version` in `Cargo.toml`, run `cargo update -p cli-otel`, update `CHANGELOG.md` and merge.
Wait for CI to pass on the merged commit. On that commit, run `cargo semver-checks` before you push
the tag. It compares the public API with the latest release on crates.io and fails if the version is
too small for the changes. Then push the matching `vX.Y.Z` tag on that commit. crates.io never lets
a version be published twice, so never move or recreate a pushed tag and release a fix as a new
version. The workflow checks the tag against `Cargo.toml`, runs the tests, publishes through Trusted
Publishing and creates the GitHub release.
