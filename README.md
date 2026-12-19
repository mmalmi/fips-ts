# fips-ts

Browser TypeScript implementation of FIPS — node identity, FMP / FSP,
WebSocket, WebRTC, and virtual-Ethernet transports, endpoint bytes,
service-port datagrams, and browser endpoint helpers.

This package is tested for byte-for-byte wire compatibility with the FIPS
protocol (current Noise IK/XK wire format), verified live against both the
[Nostr VPN Rust FIPS](https://github.com/mmalmi/fips) fork and the unmodified
[original FIPS (`jmcorgan/fips`)](https://github.com/jmcorgan/fips) daemon
(`master`, covering multipath peering, direct and transit-routed FSP datagrams,
and upstream-initiated FSP rekey). See [`docs/rust-compat.md`](docs/rust-compat.md)
for wire details, [`interop/README.md`](interop/README.md) for running the
interop suites, and
[`packages/core/test/interop/upstream-daemon-interop.test.ts`](packages/core/test/interop/upstream-daemon-interop.test.ts)
for the upstream daemon compatibility tests.

## Layout

```
packages/core              FipsNode, identity, NIP-19 npub, FMP / FSP codecs,
                           Noise IK + XK over secp256k1, routing, services
packages/transport-memory  In-process transport for tests and same-page peers
packages/transport-ethernet  Full-frame virtual Ethernet transport for browser
                           VMs and virtual NICs (EtherType 0x2121)
packages/transport-websocket  Explicit WSS first adjacency with bounded queues
packages/transport-webrtc  RTCDataChannel transport and optional signed kind
                           37195 Nostr peer adverts
packages/browser           IndexedDB identity store + createBrowserFipsNode
apps/demo                  Vanilla-TS Vite demo
tests/e2e                  Playwright acceptance tests
interop/rust-bridge        Cargo binary depending on ~/src/fips for live
                           Rust ↔ TS handshake interop
interop/upstream-native-client.rs  Native API client compiled against unmodified
                           jmcorgan/fips for live upstream FSP interop tests
fixtures/rust-vectors      Deterministic codec vectors
docs/                      Architecture, rust-compat, signal protocol
```

## Quickstart

```sh
pnpm install --frozen-lockfile
pnpm dev               # open http://127.0.0.1:5173
pnpm typecheck         # single-pass workspace typecheck
pnpm build             # tsc -b across all packages + demo bundle
pnpm test:unit         # unified vitest unit suite (all 5 packages)
pnpm test:e2e          # parallel chromium playwright tests
pnpm release:check     # typecheck + unit + deterministic build + e2e + archive verification

# Optional: live Rust ↔ TS interop (needs a local Rust FIPS checkout; see interop/README.md)
cargo build --release --manifest-path interop/rust-bridge/Cargo.toml
pnpm test:interop      # opt-in Rust bridge interop tests
pnpm test:e2e:rust     # opt-in Chromium ↔ Rust WebRTC interop test
```

## Architecture

```
application endpoint bytes or service-port datagrams
  → FSP end-to-end session (Noise XK over secp256k1)
  → FMP mesh / link layer (Noise IK over secp256k1)
  → WSS seed, WebRTC datachannel, virtual Ethernet, or MemoryTransport in tests
```

An explicit WSS seed supplies the first adjacency when no physical peer is
already reachable. Link offers and answers then use the generic service on FSP
DataPacket port 257; they do not allocate an FSP message type. Nostr relays may
carry signed peer adverts, but never FIPS packets or WebRTC signaling.

Applications may supply a `discoveryProvider` with `publish` and `subscribe`
methods to `WebRtcTransport`. This routes ordinary signed kind-37195 events
through application-owned storage and pubsub, with the same namespace,
signature and expiry validation. When a provider is supplied, the transport
opens no Nostr relay clients; an empty relay list is valid. The application
owns the provider's lifetime and can restore saved events before network
responses arrive. Cached adverts still require a reachable carrier for a new
connection; they do not replace authenticated FIPS routing or signaling.

`WebRtcTransport` defaults to `stun:stun.l.google.com:19302` and
`stun:stun.cloudflare.com:3478`, with a 2-second ICE gathering limit so silent
STUN servers do not block local connections. Set `stunServers: []` to gather
host candidates only, or supply custom `stunServers` and `iceGatherTimeoutMs`.
The package exports `DEFAULT_STUN_SERVERS` and `DEFAULT_ICE_GATHER_TIMEOUT_MS`.

The invariant: **WebRTC connects adjacent peers. FIPS routes opaque bytes to node identities. Applications route their own content.** Don't push content hashes into FIPS.

`VirtualEthernetTransport` takes a generic port with `onFrame(listener)` and
`sendFrame(frame)`. Both callbacks carry complete Ethernet frames without an
FCS, making the package independent of any particular browser VM. Discovery
beacons are consumed by `FipsNode` and establish a real FMP link automatically.
For native-mesh transit, set `FipsNodeConfig.routingMode` to `reply_learned`.
That mode mirrors Rust FIPS reverse-path learning: authenticated session traffic
and successful lookup replies reinforce expiring, weighted next-hop routes.
`defaultRoute` remains available for fixed test and point-to-point topologies.

For endpoints that must not publish their private topology, opt in to
`strictClient: true`. It requires forwarding to be disabled, publishes neither TreeAnnounce
nor Bloom filters, negotiates the existing ClientSupport/ClientOnly role,
and sends only the intended endpoint coordinates in lookups and FSP frames.
It selects `reply_learned` routing locally; multi-hop transit must also support
ReplyLearned routing. A legacy or Tree-only route never triggers a fallback
to topology publication. Ordinary nodes keep their existing routing behavior.
Intended sender and recipient identities remain in routing envelopes; applications
must distinguish explicit communication from idle peer discovery.

Use `peerId` to match a peer to a Nostr public key. Peer, datagram and
endpoint-data events and registered service handlers expose the authenticated
remote key as 64 lowercase hex digits. Session events expose it once the
handshake authenticates the peer. A pending session can carry only a routing
address. For example, `node.on("peer", ({ peerId }) => ...)` identifies the
same device across WebRTC and WebSocket, even when their compressed keys have
different prefixes. Use `remotePubkey`, `src`, or a service handler's `reply`
when sending. To compare a configured public key with an event's `peerId`,
convert it with `peerIdFromPubkey(hex)`.

An anonymous reader can set `blockedPeerPubkeys` before starting and call
`await node.setBlockedPeerPubkeys(keys)` when its own/sibling identities change.
Keys may be x-only or compressed hex. The deny set changes synchronously;
the returned promise acknowledges cancellation and closure of old connections
before permitted peers reconnect. The same node, service registrations and
listeners remain usable. Identical sets do nothing, closure failures reject,
and stopping the node during an update prevents it from restarting. Admission
applies to authenticated identities on every carrier, including URL-based
WebSocket bootstrap, and to routed end-to-end sessions.

See [`docs/architecture.md`](docs/architecture.md), [`docs/rust-compat.md`](docs/rust-compat.md), [`docs/signal-protocol.md`](docs/signal-protocol.md), [`docs/hashtree-integration.md`](docs/hashtree-integration.md).

## License

MIT.

## Sharing forwarding capacity

Pass one `PeerSharing` instance to a forwarding node and its application upload
handler. Bare nodes retain their previous behavior when no budget is supplied.
For an interactive browser, the host can pause donations using local signals.

```ts
const sharing = new PeerSharing({ paused: () => metered || underLoad });
const node = new FipsNode({ identity, transports, forwarding: true, sharing });
sharing.recordContribution(peerId, verifiedUsefulBytes);
sharing.setCredit(peerId, remainingAuthorizedBytes);
```

Only record verified, requested work. Transit uses the authenticated ingress
identity. A claimed packet source cannot earn or spend someone else's balance.
Credit replaces a local byte allowance. It neither purchases service nor enables
wallet spending. Balances are volatile, expire after 24 hours of inactivity and
are bounded at 64 MiB each. Saved work can be spent during a later transfer.

Defaults give every peer 8 KiB/s of free capacity (16 KiB burst), shared across
all peers at 32 KiB/s (64 KiB burst). Both allowances refill continuously.
Raise `freePeerRate`, `freeTotalRate` and the corresponding burst sizes to
donate more without requiring repayment.
The shared ceiling of 16 MiB/s and 16,384 admissions/s applies in 250 ms windows
to all peers. Each admission is a forwarded session payload or application chunk,
excluding protocol overhead. This limits accepted work, not incoming link processing.
Local delivery stays independent. Transit drops over-budget packets immediately.
Upload callers can pace chunks with `chunkLimit` and `reserve`, refunding the
unwritten suffix once. There are no background timers or unbounded waiting queues.

Run `pnpm build:packages && node scripts/simulate-sharing.mjs` to compare synthetic
contribution multipliers, one-way transfers, identity churn and volunteered capacity.

## Multipath application traffic

### Single-path delivery and failover

With `reply_learned` routing, the sender normally keeps one first hop for
an established session. A change in another relay's score alone won't move
traffic. If the current hop disconnects or routing marks it failed, the
sender can use a live backup without waiting for a capacity trial. A silent
failure still needs to be detected. Forwarders choose their own next hops,
so packets can still arrive out of order.

### Opt-in adaptive multipath

Set `adaptiveMultipath: true` on the node to let unbound sessions
try a second learned relay. This uses authenticated receiver reports and existing
adjacencies. It opens no new connections, sends no probe traffic and leaves
direct delivery, explicit bindings, transit and sharing allowances alone.
Up to 64 destinations can track a trial. Small packets stay on the primary.

A trial needs two consecutive intervals of sustained traffic at similar
delivery rates, with at least 32 packets and 32 KiB delivered per interval.
The rate estimates delivered FSP bytes, including retransmissions. Start with
one eighth of bulk bytes on the alternate. Grow to one quarter, one third
and at most one half only while delivery improves by at least 5%.

Back off for 30 seconds if the gain disappears, feedback goes stale, losses
or latency grow too high, or congestion is signaled. Early arrivals can
produce temporary gaps in the sequence. More than 5% reordering requires
both an improving rate and a shorter round trip to continue. No receipt is
attributed to a specific relay. Multipath cannot guarantee an improvement,
particularly when the routes share a bottleneck.

Explicit bindings work independently of this setting. Setting `defaultRoute`
disables adaptive trials.

### Explicit bindings

To schedule
one session using end-to-end capacity and delay estimates, bind two to four
connected first hops. Each can forward across additional hops. Set the best
fallback first. Identities are hex node addresses or compressed public keys.

```ts
node.setSourcePaths(destination, [
  { nextHop: a, bytesPerSecond: 1_000_000, delayMs: 8 },
  { nextHop: b, bytesPerSecond: 500_000, delayMs: 12 },
]);
await node.sendDatagram({ dst: destination, dstPort: 42, payload });
node.setSourcePaths(destination, []); // Resume ordinary routing.
```

Each application packet takes one eligible path with the earliest estimated
arrival. The hints describe wire capacity and one-way delay. They do not pace
transmission. A send fails if every bound path is unavailable or too small.
Setup, control traffic and downstream forwarding retain their normal routing.
The limit is 64 bound destinations per node.

Datagrams may be reordered or lost. Use TCP/FIPS for ordered streams. Its ACKs
confirm transport receipt and cannot identify or credit a particular relay.
For explicit bindings, when session reports show over one third of at least 32 new packets reordered,
the sender prefers the first usable path for five seconds. Shared bottlenecks
and inaccurate estimates can still erase the gain.

After `pnpm build:packages`, run `node scripts/bench-multipath.mjs` to measure
selection cost. Run `node scripts/simulate-multipath.mjs` with an optional path
to a built `@fips/tcp` 0.2.11 entry point (default
`../fips-tcp/ts/dist/index.js`). It checks 1 MiB and 12 MiB streams and their cumulative
ACKs over simulated links, including unequal rates, delay, loss, convergence,
a bad estimate and an outage.
