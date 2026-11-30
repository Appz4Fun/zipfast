# Show the available commands.
[default]
default:
    @just --list

# Build and run the release command-line tool with optional arguments.
[positional-arguments]
run *args:
    cargo run --locked --release --bin zipfast -- "$@"

# Build the release command-line tool.
build-release:
    cargo build --locked --release --bin zipfast

# Build the debug command-line tool.
build-debug:
    cargo build --locked --bin zipfast

alias build := build-release

# Format Rust.
fmt:
    cargo fmt --all

# Check formatting without changing files.
fmt-check:
    cargo fmt --all -- --check

# Check Rust with Clippy, with and without persistent-partials, and treat warnings as errors.
lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --all-targets --locked --features persistent-partials -- -D warnings

# Run the workspace tests and doctests, with and without persistent-partials (25 to 45 minutes).
test:
    cargo test --workspace --all-targets --locked
    cargo test --workspace --all-targets --locked --features persistent-partials
    cargo test --workspace --doc --locked
    cargo test --workspace --doc --locked --features persistent-partials

# Run one test file from tests/, e.g. `just test-file seven_zip_cut_member`.
test-file name *args:
    cargo test --locked --test {{ name }} {{ args }}

# Run a benchmark from examples/, e.g. `just bench crc32_bench`.
[positional-arguments]
bench name *args:
    name="$1"; shift; cargo run --locked --release --example "$name" -- "$@"

# Check zipview builds and passes its tests on its minimum supported Rust (1.100).
msrv:
    cargo +1.100.0 test -p zipview --locked

# Audit both lock files for advisories (needs cargo-audit).
audit:
    cargo audit --file Cargo.lock
    cargo audit --file crates/zipview/fuzz/Cargo.lock

# Smoke-fuzz the zipview ZIP parser for `seconds` (needs nightly and cargo-fuzz).
[working-directory('crates/zipview')]
fuzz seconds="120":
    cargo run --locked --example seedcheck
    mkdir -p fuzz/corpus/fuzz_zip
    cargo +nightly fuzz run fuzz_zip fuzz/corpus/fuzz_zip fuzz/seeds -- -max_total_time={{ seconds }} -rss_limit_mb=4096
    git diff --exit-code -- fuzz/Cargo.lock

# Run the CI gates in order: formatting, lint, tests, and a release build.
ci: fmt-check lint test build-release
