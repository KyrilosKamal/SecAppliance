#!/bin/sh
# Build SecAppliance (Rust) from the current checkout and install the
# binary to ${PREFIX:-$HOME/.local}/bin. Requires a Rust toolchain
# (cargo >= 1.89). No Python is used or required.
set -eu
cd "$(dirname "$0")/.."
PREFIX="${PREFIX:-$HOME/.local}"
command -v cargo >/dev/null 2>&1 || {
  echo "error: cargo not found. Install Rust via https://rustup.rs first." >&2
  exit 1
}
cargo build --release --workspace --locked
mkdir -p "$PREFIX/bin/config"
cp target/release/secappliance "$PREFIX/bin/secappliance"
cp config/signatures.json config/cve_signatures.json "$PREFIX/bin/config/"
chmod +x "$PREFIX/bin/secappliance"
echo "Installed: $PREFIX/bin/secappliance"
"$PREFIX/bin/secappliance" --version
