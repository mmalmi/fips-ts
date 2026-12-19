// pnpm build:packages && node scripts/simulate-multipath.mjs [path/to/@fips/tcp/dist/index.js]
// Real TCP/FIPS sender + receiver. The path model replaces only the network.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { ReceiverReports } from "../packages/core/dist/mmp/receiverReports.js";
import { AdaptivePaths } from "../packages/core/dist/node/AdaptivePaths.js";
import { SourcePaths } from "../packages/core/dist/node/SourcePaths.js";
const { Stack, MarkerStatus, Segment } = await import(process.argv[2]
  ? pathToFileURL(process.argv[2]).href : new URL("../../fips-tcp/ts/dist/index.js", import.meta.url).href);

const small = 1024 * 1024, size = 12 * small;
const input = Buffer.alloc(size);
for (let i = 0; i < size; i++) input[i] = (i * 13 + (i >>> 10) + (i >>> 17)) & 255;
const overhead = 110; // FMP + routed envelope + FSP service headers and tags
const fast = { bytesPerSecond: 1_000_000, delayMs: 8 };
const half = { ...fast, bytesPerSecond: 500_000 };
const late = { ...fast, delayMs: 31 };
const cases = [
  ["equal", fast, fast],
  ["unequal", fast, half],
  ["delay", fast, late],
  ["loss", fast, half, { loss: 0.003 }],
  ["shared", fast, fast, { shared: 1_000_000 }],
  ["bad estimate", fast, late, { estimate: fast }],
  ["outage", fast, half, { outage: true }],
];

function run([name, p, q, { shared, loss, estimate, outage, silent } = {}], mode, size = small) {
  const adaptive = new AdaptivePaths("0", "1");
  const hints = [p, estimate ?? q].map((path, i) => ({ ...path, nextHop: String(i) }));
  const schedule = new SourcePaths(hints);
  const reports = new ReceiverReports();
  const a = new Stack({ sendBuffer: size }, 11n), b = new Stack({}, 22n);
  b.listen(443);
  const client = a.connect("b", 443, 0);
  for (let i = 0; i < 4; i++) {
    for (const o of a.drainOutbound()) b.input("a", o.bytes, 0);
    for (const o of b.drainOutbound()) a.input("b", o.bytes, 0);
  }
  const server = b.accept(443);
  assert.notEqual(server, undefined);
  const { accepted, marker } = a.writeWithMarker(client, input.subarray(0, size), 0);
  assert.equal(accepted, size);
  const lanes = [p, q].map(path => ({ ...path, free: 0, bytes: 0 }));
  let sent = 0, payloadBytes = 0, read = 0, reordered = 0, highest = 0, bottleneck = 0, wire = 0, lost = 0;
  let seed = 193;
  const pending = new Map();
  function queue(at, fromA, bytes, ordinal, sentAt, lastHop = false) {
    const t = Math.ceil(at);
    if (!pending.has(t)) pending.set(t, []);
    pending.get(t).push({ fromA, bytes, ordinal, at, sentAt, lastHop });
  }
  for (let t = 0; t < 480_000; t++) {
    const events = pending.get(t);
    if (events) {
      pending.delete(t);
      for (const e of events.sort((x, y) => x.at - y.at)) {
        if (e.fromA === "report") {
          if (mode === "earliest") schedule.receiverReport(e.bytes, t);
          if (mode === "adaptive") adaptive.report(e.bytes, t, t);
        } else if (e.lastHop) {
          bottleneck = Math.max(bottleneck, t) + (e.bytes.length + overhead) * 1000 / shared;
          queue(bottleneck, true, e.bytes, e.ordinal, e.sentAt);
        } else if (e.fromA) {
          reports.recordPacket(BigInt(e.ordinal), e.sentAt, e.bytes.length, t);
          if (e.ordinal < highest) reordered++;
          highest = Math.max(highest, e.ordinal);
          b.input("a", e.bytes, t);
        } else a.input("b", e.bytes, t);
      }
      const buf = b.read(server, size, t);
      assert.ok(input.subarray(read, read + buf.length).equals(buf));
      read += buf.length;
      const status = a.markerStatus(marker);
      assert.notEqual(status, MarkerStatus.ConnectionGone, name + " lost stream in " + mode);
      if (status === MarkerStatus.Acked) {
        assert.equal(read, size);
        return { name, mode, ms: t, Mbps: +(8 * read / t / 1000).toFixed(2), reordered, lost,
          extraBytes: payloadBytes - size, wire, second: lanes[1].bytes };
      }
    }
    if (t && t % 1000 === 0) {
      const report = reports.build(t);
      if (report && !silent) {
        queue(t + 8, "report", report);
        wire += report.length + overhead - 4;
      }
    }
    a.poll(t); b.poll(t);
    for (const { bytes } of a.drainOutbound()) {
      const n = bytes.length + overhead;
      const available = i => !(outage && i === 1 && t >= (size === small ? 200 : 4200) && t < (size === small ? 550 : 5600));
      let i = mode === "single" ? 0 : mode === "round robin" ? sent % 2
        : mode === "adaptive" ? +adaptive.select(t, n)
        : schedule.select(t, n, hop => available(+hop) ? +hop : undefined);
      if (!available(i)) i = 0;
      const lane = lanes[i];
      lane.bytes += n;
      wire += n;
      lane.free = Math.max(lane.free, t) + n * 1000 / lane.bytesPerSecond;
      sent++;
      payloadBytes += Segment.decode(bytes).payload.length;
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      if (loss && seed / 2 ** 32 < loss) { lost++; continue; }
      queue(lane.free + lane.delayMs, true, bytes, sent, t, !!shared);
    }
    for (const { bytes } of b.drainOutbound()) {
      queue(t + 8, false, bytes, 0); // independent ACK path
      wire += bytes.length + overhead;
    }
  }
  throw new Error(name + " timed out in " + mode + " read=" + read + " sent=" + sent);
}

const results = cases.map(test => ["single", "round robin", "earliest", "no feedback"].map(mode => run(test, mode)));
console.table(results.flat());
assert.ok(results[0][2].Mbps > 1.65 * results[0][0].Mbps);
assert.ok(results[1][2].Mbps > 1.2 * results[1][0].Mbps);
assert.ok(results[2][2].reordered < results[2][1].reordered);
assert.ok(results[4][2].Mbps <= 1.02 * results[4][0].Mbps);
assert.ok(results[5][2].ms < results[5][3].ms);
assert.ok(results[6][2].second > 0);
assert.ok(results[6][2].Mbps > results[6][0].Mbps);

const longer = [...cases.slice(0, 5), cases[6], ["no reports", fast, fast, { silent: true }]];
const sustained = longer.map(test => ["single", "adaptive", "round robin"].map(mode => run(test, mode, size)));
console.table(sustained.flat());
for (const [single, adaptive] of sustained.slice(0, 3)) {
  assert.ok(adaptive.Mbps > 1.15 * single.Mbps, single.name);
  assert.equal(adaptive.extraBytes, 0, single.name);
}
const [shared, trial] = sustained[4];
assert.ok(trial.second > 0 && trial.second < size / 32);
assert.ok(trial.ms <= shared.ms * 1.03);
assert.equal(sustained[6][1].second, 0);
assert.equal(sustained[6][0].ms, sustained[6][1].ms);
assert.equal(run(cases[0], "adaptive").second, 0);
