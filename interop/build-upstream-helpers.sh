#!/bin/sh
# Build the unmodified upstream jmcorgan/fips binaries and the small native API
# client driver (`interop/upstream-native-client.rs`) used by
# `packages/core/test/interop/upstream-daemon-interop.test.ts`.
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 <path-to-jmcorgan-fips> [output-client-bin]" >&2
  exit 2
fi

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
UPSTREAM_DIR=$(CDPATH='' cd -- "$1" && pwd)
CLIENT_SRC="$SCRIPT_DIR/upstream-native-client.rs"

BUILD_JSON=$(mktemp)
trap 'rm -f "$BUILD_JSON"' EXIT

(
  cd "$UPSTREAM_DIR"
  cargo build --locked --bin fips --example native-echo --message-format=json > "$BUILD_JSON"
)

eval "$(node -e '
const fs = require("node:fs");
const path = require("node:path");
const lines = fs.readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean);
let fipsBin;
let echoBin;
let fipsRlib;
for (const line of lines) {
  let msg;
  try { msg = JSON.parse(line); } catch { continue; }
  if (msg.reason !== "compiler-artifact" || !msg.target) continue;
  const kinds = Array.isArray(msg.target.kind) ? msg.target.kind : [];
  if (msg.target.name === "fips" && kinds.includes("bin") && msg.executable) {
    fipsBin = msg.executable;
  } else if (msg.target.name === "native-echo" && kinds.includes("example") && msg.executable) {
    echoBin = msg.executable;
  } else if (msg.target.name === "fips" && kinds.includes("lib")) {
    fipsRlib = (msg.filenames || []).find((f) => f.endsWith(".rlib"));
  }
}
if (!fipsBin || !echoBin || !fipsRlib) {
  console.error("Failed to locate fips binary, native-echo example, or libfips rlib from cargo output");
  process.exit(1);
}
const sq = String.fromCharCode(39);
const q = (s) => sq + String(s).split(sq).join(sq + "\\" + sq + sq) + sq;
console.log("FIPS_BIN=" + q(fipsBin));
console.log("ECHO_BIN=" + q(echoBin));
console.log("FIPS_RLIB=" + q(fipsRlib));
console.log("DEPS_DIR=" + q(path.dirname(fipsRlib)));
' "$BUILD_JSON")"

if [ "$#" -eq 2 ]; then
  case "$2" in
    /*) CLIENT_BIN="$2" ;;
    *) CLIENT_BIN="$PWD/$2" ;;
  esac
else
  CLIENT_BIN="$(dirname -- "$FIPS_BIN")/upstream-native-client"
fi
# Run rustc from $UPSTREAM_DIR so any rust-toolchain.toml in jmcorgan/fips
# selects the same compiler that built libfips.
(
  cd "$UPSTREAM_DIR"
  rustc --edition=2024 "$CLIENT_SRC" \
    --extern "fips=$FIPS_RLIB" \
    -L "dependency=$DEPS_DIR" \
    -o "$CLIENT_BIN"
)

cat <<EOF
Built unmodified upstream interop binaries:
  FIPS_UPSTREAM_BIN=$FIPS_BIN
  FIPS_UPSTREAM_ECHO=$ECHO_BIN
  FIPS_UPSTREAM_CLIENT=$CLIENT_BIN

Run the full 5-test suite (Linux / FreeBSD):
  FIPS_RUN_INTEROP=1 FIPS_RUN_UPSTREAM_INTEROP=1 \\
    FIPS_UPSTREAM_BIN='$FIPS_BIN' \\
    FIPS_UPSTREAM_ECHO='$ECHO_BIN' \\
    FIPS_UPSTREAM_CLIENT='$CLIENT_BIN' \\
    pnpm exec vitest run packages/core/test/interop/upstream-daemon-interop.test.ts
EOF
