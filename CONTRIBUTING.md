# Contributing

SecAppliance v4.0.0 is a Rust workspace. The only toolchain needed is Rust
(1.89+) with rustfmt and Clippy.

## Set up

```bash
git clone https://github.com/KyrilosKamal/SecAppliance.git
cd SecAppliance
cargo test --workspace --all-features
```

## Ground rules

1. **Tests first.** Write a test that fails for the right reason, then fix.
   Do not delete or weaken an existing test to make a change pass.
2. **No live network in tests.** Use fakes and loopback servers on port 0.
   Live-Windows tests are env-gated and `#[ignore]`d
   (`crates/secappliance-windows/tests/live_windows.rs`).
3. **Never report a skipped check as clean.** When a check cannot run, say
   so (a `not_testable` state and a scan limitation).
4. **Validate arguments before touching the filesystem**, and keep
   credentials out of argv, logs, and reports. SSH host keys are never
   auto-trusted.
5. **Bounded everything**: concurrency, rate, timeouts, output sizes.
   No unbounded task creation.
6. **Run the full gate before submitting:**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```

CI mirrors these checks on Linux, Windows, and macOS.
