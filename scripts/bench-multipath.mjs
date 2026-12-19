// pnpm build:packages && node scripts/bench-multipath.mjs [baseline LearnedRouteTable.mjs]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { LearnedRouteTable } from "../packages/core/dist/node/LearnedRouteTable.js";
import { SourcePaths } from "../packages/core/dist/node/SourcePaths.js";

const before = process.argv[2] && (await import(pathToFileURL(process.argv[2]).href)).LearnedRouteTable;
const runs = 250_000;
const always = () => true;
const resolve = id => id;
function bench(label, pick) {
  const samples = [];
  let checksum = 0;
  for (let trial = 0; trial < 11; trial++) {
    const start = performance.now();
    for (let i = 0; i < runs; i++) checksum += pick(i).charCodeAt(0);
    samples.push((performance.now() - start) * 1e6 / runs);
  }
  assert.ok(checksum > 0);
  console.log(label, samples.sort((a, b) => a - b)[5].toFixed(1), "ns/selection");
}
for (const n of [1, 2, 4]) {
  const hops = Array.from({ length: n }, (_, i) => String(i + 1));
  for (const [label, Table] of [["baseline", before], ["learned", LearnedRouteTable]]) {
    if (!Table) continue;
    const table = new Table();
    for (const hop of hops) for (let i = 0; i < +hop; i++) table.learn("dest", hop, i, 60, 4);
    bench(label + " " + n, () => table.selectNextHop("dest", 100, always));
  }
  if (n > 1) {
    const schedule = new SourcePaths(hops.map(nextHop => ({
      nextHop, bytesPerSecond: +nextHop * 1_000_000, delayMs: 8,
    })));
    let clock = 0;
    bench("explicit " + n, () => schedule.select(clock++ / 8, 1100, resolve));
  }
}
