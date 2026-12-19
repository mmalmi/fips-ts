import { expect, it } from "vitest";
import { SourcePaths } from "../src/node/SourcePaths.js";
import { ReceiverReports } from "../src/mmp/receiverReports.js";

const paths = [
  { nextHop: "a", bytesPerSecond: 1_000_000, delayMs: 8 },
  { nextHop: "b", bytesPerSecond: 500_000, delayMs: 8 },
];
const resolve = (peer: string) => peer;

it("uses available wire time, skips unavailable paths and forgets drained queues", () => {
  const set = new SourcePaths(paths);
  const sent = Array.from({ length: 3000 }, () => set.select(0, 1000, resolve));
  expect(sent.filter(h => h === "a")).toHaveLength(2000);
  expect(set.select(0, 1000, () => undefined)).toBeUndefined();
  expect(set.select(0, 1000, h => h === "b" ? h : undefined)).toBe("b");
  expect(set.select(3000, 1000, resolve)).toBe("a");
  for (const rate of [0, -1, Infinity, NaN, 1.5, 2 ** 32]) {
    expect(() => new SourcePaths([paths[0], { ...paths[1], bytesPerSecond: rate }])).toThrow();
  }
});

it("reduces striping for five seconds on heavy authenticated reordering, then resumes", () => {
  const set = new SourcePaths(paths);
  const rr = new ReceiverReports();
  for (let i = 0; i < 100; i++) rr.recordPacket(BigInt(i ^ 1), i, 1000, i);
  const report = rr.build(100)!;
  set.receiverReport(report, 100);
  set.receiverReport(report, 4999);
  for (let i = 0; i < 10; i++) expect(set.select(5099, 1000, resolve)).toBe("a");
  expect(set.select(5100, 1000, resolve)).toBe("b");
});

it("starts a fresh feedback window after session replacement", () => {
  const set = new SourcePaths(paths);
  const rr = new ReceiverReports();
  for (let i = 0; i < 100; i++) rr.recordPacket(BigInt(i ^ 1), i, 1000, i);
  set.receiverReport(rr.build(100)!, 100);
  set.resetFeedback();
  expect(Array.from({ length: 3 }, () => set.select(101, 1000, resolve))).toContain("b");
});
