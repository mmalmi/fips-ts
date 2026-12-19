// Run after pnpm build:packages. Synthetic 1 KiB requests, deterministic clock, no sockets.
import { strict as assert } from "node:assert";
import { PeerSharing } from "../packages/core/dist/index.js";
const KiB = 1024, MiB = KiB * KiB;
function simulate(options, peers, seconds = 60) {
  let now = 0;
  const ledger = new PeerSharing({ ...options, now: () => now });
  const result = peers.map(() => 0);
  for (const [i, p] of peers.entries()) {
    ledger.recordContribution(String(i), (p.saved ?? 0) * KiB);
    ledger.setCredit(String(i), (p.credit ?? 0) * KiB);
  }
  for (; now < 1000 * seconds; now += 250) {
    for (const [i, p] of peers.entries()) {
      if (p.earn) ledger.recordContribution(String(i), p.earn * KiB / 4);
      const id = p.rotate ? String(i) + "-" + now : String(i);
      for (let j = 0; j < (p.want ?? 1024) / 4; j++) {
        if (ledger.reserve(id, KiB).delayMs) break;
        result[i]++;
      }
    }
  }
  return result.map(n => +(n / seconds).toFixed(2));
}
const saved = { saved: 32 * 1024 };
const cap = { bytesPerSecond: MiB };
const solo = simulate(cap, [saved], 20);
const light = simulate(cap, [{saved: 32768, want: 16}, saved], 20);
const unequal = simulate(cap, [{saved: 256}, {saved: 768}], 1);
const equal = simulate(cap, [saved, saved]);
const asymmetric = simulate(cap, [{}, {credit: 8192}, {saved: 8192}]);
const rotation = simulate(cap, Array.from({length: 8}, () => ({rotate: true})), 8);
const donation = simulate({ ...cap, freeTotalRate: MiB, freePeerRate: MiB,
  freePeerBurst: MiB, freeTotalBurst: MiB }, [{}, {}]);
const scan = [0, 0.5, 1, 2, 4].map(factor => {
  const served = simulate(cap, [{earn: 128 * factor}, {}, {earn: 512 * factor}]);
  return {factor, served, useful: Math.min(128, served[0]) + Math.min(512, served[2]),
    unearned: served[1] + Math.max(0, served[0] - 128) + Math.max(0, served[2] - 512)};
});
console.log("Mean KiB/s per peer", {solo, light, unequal, equal, asymmetric, rotation, donation});
console.table(scan.map(r => ({...r, served:r.served.join(", ")})));
assert.equal(solo[0], 1024);
assert(light[1] > 970);
assert(Math.abs(equal[0] - equal[1]) < 12);
assert(asymmetric[1] > 10 * asymmetric[0] && asymmetric[2] > 10 * asymmetric[0]);
assert(rotation.reduce((a,b) => a+b, 0) <= 32 + 64 / 8);
assert(donation.every(n => n > 500));
assert.equal(scan.find(r => r.useful === 640)?.factor, 1);
