import { expect, it } from "vitest";
import { AdaptivePaths } from "../src/node/AdaptivePaths.js";
import { ReceiverReports } from "../src/mmp/receiverReports.js";

function fixture() {
  const paths = new AdaptivePaths("primary", "other");
  const reports = new ReceiverReports();
  let time = 0, seq = 0;
  function send(count = 100, { loss = false, reorder = false, rtt = 20, feedback = true, bytes = 1000 } = {}) {
    let second = 0;
    for (let i = 0; i < count; i++) {
      const t = time + Math.floor(1000 * (i + 1) / count);
      if (paths.select(t, bytes) === "other") second++;
      if (loss && i % 10 === 0) seq++;
      reports.recordPacket(BigInt(reorder ? seq ^ 1 : seq), t - rtt, bytes, t);
      seq++;
    }
    time += 1000;
    const body = reports.build(time)!;
    if (feedback) paths.report(body, time, time);
    return second;
  }
  function trial() { expect([send(), send(), send()]).toEqual([0, 0, 0]); }
  return { paths, send, trial };
}

it("grows a sustained transfer only after a measured improvement", () => {
  const { paths, send, trial } = fixture();
  trial();
  expect(paths.select(3001, 100)).toBe("primary");
  expect(send(120)).toBe(15);
  expect(send(140)).toBe(35);
  expect(send(162)).toBe(54);
  expect(send(200)).toBe(100);
  expect(send(180)).toBe(90);
  expect(paths.select(9000, 1000)).toBe("primary");
  expect(send(180)).toBe(0);
});

it.each([{}, { loss: true }, { reorder: true }, { rtt: 150 }])("reverts on no gain or unhealthy feedback %j", bad => {
  const { send, trial } = fixture();
  trial();
  expect(send(Object.keys(bad).length ? 140 : 100, bad)).toBeGreaterThan(0);
  expect(send(140)).toBe(0);
});

it("keeps small and feedback-starved traffic on one route", () => {
  const { send, trial } = fixture();
  for (let i = 0; i < 6; i++) expect(send(500, { bytes: 100 })).toBe(0);
  expect(send()).toBe(0);
  expect(send()).toBe(0);
  for (let i = 0; i < 3; i++) send(120, { feedback: false });
  expect(send(120, { feedback: false })).toBe(0);
});
