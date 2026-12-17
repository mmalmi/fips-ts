# Rust ↔ TypeScript interop

Two pieces:

- `rust-bridge/` — a tiny Cargo binary whose `fips-core` and `fips-identity`
  dependency aliases point by path to the `nvpn-fips-core` and
  `nvpn-fips-identity` packages in the local
  [Nostr VPN FIPS implementation](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/fips)
  checkout. It runs a Noise IK or XK **responder**, reads 4-byte big-endian
  length-prefixed frames from stdin, and writes responses to stdout.
- The Vitest suite at `packages/core/test/interop/noise-interop.test.ts`
  spawns the bridge and drives the **initiator** side from TypeScript.
  Both IK and XK patterns are exchanged, and a transport-message
  round-trip after each handshake verifies the split CipherStates agree.

## Build the bridge

```sh
cargo build --release --manifest-path interop/rust-bridge/Cargo.toml
```

To reuse a debug build or another checkout's build, set `FIPS_RUST_BRIDGE_BIN`
to the bridge executable path when running the tests. All interop cases share
this setting and also honor `CARGO_TARGET_DIR` for the default release build.

## Run the interop tests

```sh
pnpm --filter '@fips/core' test:unit
```

(They auto-skip if the bridge binary isn't built, so the rest of the suite
stays green in environments without a Rust toolchain.)

For the browser WebRTC interop test, build the native fixture before running
Playwright so compilation does not consume its 90-second startup deadline:

```sh
cargo build --manifest-path ../fips/Cargo.toml --bin fips-webrtc-echo-fixture
FIPS_RS_FIXTURE_BIN=../fips/target/debug/fips-webrtc-echo-fixture pnpm test:e2e
```

Point `FIPS_RS_FIXTURE_BIN` at the resulting executable when using a custom
`CARGO_TARGET_DIR`. Without it, the test retains its `cargo run` convenience path.

## Upstream `jmcorgan/fips` daemon interop

`packages/core/test/interop/upstream-daemon-interop.test.ts` runs live UDP and
FSP interoperability tests against an unmodified upstream `jmcorgan/fips`
daemon (`FIPS_UPSTREAM_BIN`).

The full 5-test suite uses three binaries built from an unmodified
`jmcorgan/fips` checkout:

- `FIPS_UPSTREAM_BIN`: the upstream `fips` daemon (`target/debug/fips`)
- `FIPS_UPSTREAM_ECHO`: upstream's `crates/fips/examples/native-echo.rs`
  example (`target/debug/examples/native-echo`; upstream gates its `main` to
  Linux and FreeBSD)
- `FIPS_UPSTREAM_CLIENT`: `interop/upstream-native-client.rs` from this repo,
  compiled against the unmodified upstream `fips` library
  (`fips::native::client::FipsStream`)

Build all three against a local `jmcorgan/fips` checkout with:

```sh
./interop/build-upstream-helpers.sh /path/to/jmcorgan-fips
```

Or build them manually:

```sh
# Inside an unmodified jmcorgan/fips checkout (run both commands from the
# checkout root so any rust-toolchain.toml selects the same rustc for both):
cargo build --locked --bin fips --example native-echo

rustc --edition=2024 /path/to/fips-ts/interop/upstream-native-client.rs \
  --extern fips=target/debug/deps/libfips-<hash>.rlib \
  -L dependency=target/debug/deps \
  -o target/debug/upstream-native-client
```

Then run the suite from `fips-ts`:

```sh
# Transit test only:
FIPS_RUN_INTEROP=1 FIPS_UPSTREAM_BIN=/path/to/jmcorgan-fips/target/debug/fips \
  pnpm exec vitest run packages/core/test/interop/upstream-daemon-interop.test.ts

# Full 5-test suite (Linux / FreeBSD; on macOS omit FIPS_UPSTREAM_ECHO and
# FIPS_RUN_UPSTREAM_INTEROP to run transit + upstream-initiated FSP/rekey tests):
FIPS_RUN_INTEROP=1 FIPS_RUN_UPSTREAM_INTEROP=1 \
  FIPS_UPSTREAM_BIN=/path/to/jmcorgan-fips/target/debug/fips \
  FIPS_UPSTREAM_ECHO=/path/to/jmcorgan-fips/target/debug/examples/native-echo \
  FIPS_UPSTREAM_CLIENT=/path/to/jmcorgan-fips/target/debug/upstream-native-client \
  pnpm exec vitest run packages/core/test/interop/upstream-daemon-interop.test.ts
```

Set `FIPS_RUN_UPSTREAM_INTEROP=1` to fail instead of skipping when any of the
upstream binary paths are omitted.

## What this proves

A handshake-and-transport round-trip end-to-end through the Rust
implementation verifies that all of the following match byte-for-byte:

- secp256k1 ECDH with `SHA-256(x-coordinate)` post-hashing
- Noise IK + XK state machines (including the FIPS-specific deviations
  documented in `docs/rust-compat.md`)
- ChaCha20-Poly1305 with the `4×0 || u64 LE counter` nonce
- HKDF chain and the symmetric-state split

If you change anything in `packages/core/src/noise/` or `identity/index.ts`,
re-run these tests to catch interop regressions immediately.
