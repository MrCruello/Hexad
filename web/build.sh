#!/bin/sh
# Builds dist/hexad.html. Needs Rust with the wasm32-unknown-unknown target, wasm-bindgen 0.2.131 and Node.
set -eu
cd "$(dirname "$0")"
cargo build --quiet --release --lib --target wasm32-unknown-unknown --manifest-path engine/Cargo.toml
wasm-bindgen --target no-modules --no-typescript --out-dir engine/target/web \
  engine/target/wasm32-unknown-unknown/release/hexad_engine.wasm
mkdir -p ../dist
node ui/build.mjs "$PWD/engine/target/web" ../dist/hexad.html
