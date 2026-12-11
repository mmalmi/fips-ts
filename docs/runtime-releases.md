# Runtime package releases

Release the six runtime packages (`@fips/core`, `@fips/browser`,
`@fips/transport-ethernet`, `@fips/transport-memory`, `@fips/transport-webrtc`,
`@fips/transport-websocket`) from one fixed commit, with their generated `dist/`
files included in that commit. Keep all six package versions and each dependent
package's `@fips/core` release archive URL in the same cohort. Root
`pnpm.overrides` links workspace packages locally during development and
qualification while published manifests retain their versioned public archive
URLs.

## Toolchain and dependency lock

Use the pinned toolchain (`packageManager` SHA-512 in root `package.json`,
committed `pnpm-lock.yaml`, and locked TypeScript/Vitest binaries). Do not
regenerate the lockfile as part of a release. For a fresh dependency install:

```sh
pnpm install --frozen-lockfile --ignore-scripts
```

## Automated release workflow

All version bumping, deterministic compilation checks, parallel packing, archive
inspection, and packed-import verification are automated in
`scripts/release.mjs`:

1. **Bump cohort versions and `@fips/core` archive URLs**:
   ```sh
   pnpm release:bump --dry-run                 # preview next cohort
   pnpm release:bump                           # bump all 6 packages + tag URLs
   pnpm release:bump --tag runtime-v0.0.68     # explicit cohort tag
   ```
2. **Run full release qualification and pack into a task-owned output dir**:
   ```sh
   pnpm release:check --out /abs/path/to/release-out
   ```
   `release:check` verifies:
   - Cohort version and `@fips/core` URL consistency across all 6 manifests.
   - `pnpm typecheck` across all packages and demo.
   - `pnpm test:unit` across all 5 unit suites.
   - Deterministic build reproducibility (`tsc -b --force` run twice across all
     6 runtime packages, asserting byte-identical `packages/*/dist/**`).
   - `pnpm test:e2e` Chromium Playwright suite (pass `--skip-e2e` only when
     browser acceptance is run separately).
   - Parallel `pnpm pack` into `--out` plus full archive inspection (exact file
     set vs workspace `dist/`, no unsafe/unexpected paths or source maps, valid
     manifest/entrypoints, byte-for-byte member verification), isolated ESM
     import smoke test of all 6 packed archives together, and `SHA256SUMS.txt`
     generation.
3. **Pack and verify archives only** (when build/tests already ran):
   ```sh
   pnpm release:pack --out /abs/path/to/release-out
   ```
4. **Opt-in native Rust interoperability checks** (explicitly enabled; tests
   never implicitly build or download native binaries):
   ```sh
   # Browser WebRTC interop with prebuilt, hash-bound Rust fixture:
   FIPS_RS_FIXTURE_BIN=/abs/path/to/fips-webrtc-echo-fixture pnpm test:e2e:rust

   # Core native interop unit tests:
   pnpm test:interop
   ```
   Keep source and generated files unchanged while the Playwright dev server is
   running. Record opt-in skips explicitly in release receipts.

## Publication gates

Before publishing a runtime tag and the six `.tgz` assets:

1. Commit the version bump and rebuilt `packages/*/dist/` files together in one
   fixed release commit (no build caches, private plans, signing material, or
   local paths in source or archives).
2. Verify the repository's signed public refs via a cold clone, all reachable
   objects, and `git fsck`.
3. Record public build provenance binding the exact source commit, toolchain,
   lockfile, build recipe, six archive SHA-256 checksums (`SHA256SUMS.txt`),
   test results, and limitations (keep operational details in private receipts).
4. Publish the immutable `runtime-v0.0.XX` tag and six archives, then
   independently verify the downloaded public bytes against `SHA256SUMS.txt`.

## Recent cohort history

| Cohort | core | browser | ethernet | memory | webrtc | websocket | Highlights |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `runtime-v0.0.73` | 0.0.68 | 0.0.33 | 0.0.50 | 0.0.28 | 0.0.72 | 0.0.26 | Re-route established FSP sessions across carrier reconnects (#2), 90 s idle FSP session expiry (#3), 30 s silent FMP link timeout (#4), FSP K-bit hint trial-decrypt + adoption (#1), FMP K-bit epoch tracking/emission, plaintext FSP routing error handling (`CoordsRequired`/`PathBroken`/`MtuExceeded`), `Disconnect` link teardown, `SessionDatagram.pathMtu` min-folding, tree-mode foreign-root lookup guard, 64-entry wire coord depth cap, and WebRTC answer clock-skew tolerance. |
| `runtime-v0.0.72` | 0.0.67 | 0.0.32 | 0.0.49 | 0.0.27 | 0.0.71 | 0.0.25 | Restore `@fips/core` `hkdfDerive` public export (required by `@iris/calls`) with RFC 5869 KAT coverage. |
| `runtime-v0.0.71` | 0.0.66 | 0.0.31 | 0.0.48 | 0.0.26 | 0.0.70 | 0.0.24 | 58% smaller published `.tgz` cohort (387 KB → 162 KB gz: `dist/`-only without source maps, removed `@scure/base` via inline BIP-173 bech32, removed redundant `@noble/*` deps from `@fips/transport-webrtc`, removed dead v1 modules, shrunk AEAD WASM kernel 8,712 B → 8,341 B); 22–24% lower data-plane `cpu-s/GB` via sync hot paths, zero-copy transit TTL forwarding, cached tree next-hops, and `BigUint64Array` replay window; shared IndexedDB/transport helpers and extracted `FipsLookup`; 0 ESLint errors and faster unit/E2E test suites. |
| `runtime-v0.0.70` | 0.0.65 | 0.0.30 | 0.0.47 | 0.0.25 | 0.0.69 | 0.0.23 | Freestanding 8.7 KiB WASM SIMD128 ChaCha20-Poly1305 AEAD kernel in `@fips/core` (4-block vertical SIMD128 ChaCha20, 4-block delayed-reduction radix-2²⁶ Poly1305, zero imports, verify-before-decrypt, linear-memory secret scrubbing, RFC 8439 KAT self-check, automatic silent fallback to `@noble/ciphers` when WebAssembly/SIMD128 is unavailable or CSP-blocked) and single-copy FMP/FSP decrypt extraction (`aeadOpenExtract`). |
| `runtime-v0.0.69` | 0.0.64 | 0.0.29 | 0.0.46 | 0.0.24 | 0.0.68 | 0.0.22 | O(D) split-horizon `BloomAggregate`, word-wide `BloomFilter` ops, O(1) FMP established ingress, and monotonic routing/debounce/session deadlines; Rust-compatible FMP/FSP AEAD bounds, unicast Ethernet MAC validation, bounded Nostr advert & WebRTC replay checks; authenticated handshake/CP coordinate caching and non-circular link-negotiation route refresh. |
| `runtime-v0.0.68` | 0.0.63 | 0.0.28 | 0.0.45 | 0.0.23 | 0.0.67 | 0.0.21 | Security hardening across Noise handshake validation, FMP peer/epoch protection, Bloom anti-poisoning, bounded FSP responder handshakes, routing/TreeAnnounce validation, and WebRTC signaling checks; automated release checks (`scripts/release.mjs`). |
| `runtime-v0.0.67` | 0.0.62 | 0.0.27 | 0.0.44 | 0.0.22 | 0.0.66 | 0.0.20 | Atomic inbound WebRTC admission capacity reservation; retain retired FMP startup epochs for active peers (<=8/identity). |
| `runtime-v0.0.66` | 0.0.61 | 0.0.26 | 0.0.43 | 0.0.21 | 0.0.65 | 0.0.19 | Ignore Nostr adverts with JSON `null` content during cached-advert restoration. |
| `runtime-v0.0.65` | 0.0.60 | 0.0.25 | 0.0.42 | 0.0.20 | 0.0.64 | 0.0.18 | 64-hop discovery TTL, Bloom-guided lookup forwarding, debounced tree/filter broadcasts, lazy FSP receiver reports. |
| `runtime-v0.0.64` | 0.0.59 | 0.0.24 | 0.0.41 | 0.0.19 | 0.0.63 | 0.0.17 | Single-buffer FMP/FSP AEAD framing, tree-mode reply deadlock fix, bounded LRU/FIFO state caps across core & transports. |
| `runtime-v0.0.63` | 0.0.58 | 0.0.23 | 0.0.40 | 0.0.18 | 0.0.62 | 0.0.16 | Public x-only `peerId` across peer/session/datagram/service APIs; parity-agnostic session close on carrier loss. |
| `runtime-v0.0.62` | 0.0.57 | 0.0.22 | 0.0.39 | 0.0.17 | 0.0.61 | 0.0.15 | Native discovery negative-cache & rate limits, extended WebRTC offline cooldown, runtime `setPreferredAutoConnectPeers`. |
| `runtime-v0.0.61` | 0.0.56 | 0.0.21 | 0.0.38 | 0.0.16 | 0.0.60 | 0.0.14 | Namespaced `FIPS-EXT` link (`0xe0`) & session (port 257) capability negotiation; zero reserved SessionSetup/Ack flags. |
| `runtime-v0.0.60` | 0.0.55 | 0.0.20 | 0.0.37 | 0.0.15 | 0.0.59 | 0.0.13 | Bounded WebRTC offer retry and identical-offer response caching within dial deadline. |
