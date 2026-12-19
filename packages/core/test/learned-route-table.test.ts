import { describe, expect, it, vi } from "vitest";

import { LearnedRouteTable } from "../src/node/LearnedRouteTable.js";

describe("Rust-compatible reply-learned route table", () => {
  it("expires by elapsed time across wall-clock corrections", () => {
    vi.useFakeTimers();
    try {
      const table = new LearnedRouteTable();
      table.learn("dest", "hop", performance.now(), 1, 1);
      vi.setSystemTime(Date.now() + 86_400_000);
      expect(table.has("dest")).toBe(true);
      vi.setSystemTime(Date.now() - 172_800_000);
      vi.advanceTimersByTime(1_001);
      expect(table.has("dest")).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("reinforces successful paths and expires them after the configured TTL", () => {
    const table = new LearnedRouteTable();
    table.learn("dest", "slow", 1_000, 300, 4);
    table.learn("dest", "fast", 1_100, 300, 4);
    table.learn("dest", "fast", 1_200, 300, 4);

    expect(table.selectNextHop("dest", 1_300, () => true)).toBe("fast");
    expect(table.has("dest", 301_199)).toBe(true);
    expect(table.has("dest", 301_201)).toBe(false);
  });

  it("keeps a primary through candidate churn and previews, then replaces it on expiry", () => {
    const table = new LearnedRouteTable();
    const pick = (now: number) => table.selectPrimaryHop("dest", now, () => true);
    table.learn("dest", "a", 0, 1, 4);
    expect(pick(1)).toBe("a");
    for (const hop of ["b", "c", "d", "e"]) table.learn("dest", hop, 2, 30, 4);
    expect(table.candidates("dest")).toHaveLength(4);
    expect(table.selectPrimaryHop("dest", 3, hop => hop === "b", false)).toBe("b");
    expect(pick(4)).toBe("a");
    expect(pick(1_000)).toBe("b");
    expect(pick(1_001)).toBe("b");
  });

  it("requires a fresh observation before promoting a failed hop or an MTU hint", () => {
    const table = new LearnedRouteTable();
    const pick = () => table.selectPrimaryHop("dest", 10, () => true);
    table.learn("dest", "a", 0, 30, 4);
    table.recordFailure("dest", "a");
    expect(pick()).toBeUndefined();
    table.clampPathMtu("dest", "b", 1280, 2, 30, 4);
    expect(pick()).toBeUndefined();
    table.learn("dest", "b", 5, 30, 4);
    expect(pick()).toBe("b");
  });

  it("keeps at most four candidates and skips unsendable next hops", () => {
    const table = new LearnedRouteTable();
    for (let index = 0; index < 6; index += 1) {
      table.learn("dest", `hop-${index}`, 1_000 + index, 300, 4);
    }

    const selected = table.selectNextHop("dest", 2_000, (nextHop) => nextHop === "hop-5");
    expect(selected).toBe("hop-5");
  });

  it("retains each verified bottleneck without extending its lifetime on smaller replies", () => {
    const table = new LearnedRouteTable();
    table.learn("dest", "narrow", 1_000, 300, 4, 1280);
    table.learn("dest", "wide", 1_000, 300, 4, 4096);
    table.learn("dest", "narrow", 2_000, 300, 4);
    expect(table.pathMtu("dest", "narrow", 3_000)).toBe(1280);
    expect(table.pathMtu("dest", "wide", 3_000)).toBe(4096);
    expect(table.pathMtu("dest", "narrow", 301_001)).toBeUndefined();
    expect(table.has("dest", 301_001)).toBe(true);
    table.learn("dest", "narrow", 301_002, 300, 4, 1400);
    expect(table.pathMtu("dest", "narrow", 301_003)).toBe(1400);
  });

  it("decays failed paths so another live candidate wins", () => {
    const table = new LearnedRouteTable();
    table.learn("dest", "a", 1_000, 300, 4);
    table.learn("dest", "b", 1_000, 300, 4);
    table.recordFailure("dest", "a");

    expect(table.selectNextHop("dest", 2_000, () => true)).toBe("b");
  });

  it("prunes expired destinations and caps active destinations under churn", () => {
    const table = new LearnedRouteTable();
    for (let i = 0; i < 4_500; i += 1) {
      table.learn(`dest-${i}`, `hop-${i % 16}`, 1_000 + i * 100, 300, 4);
    }
    const map = Reflect.get(table, "routes") as Map<string, unknown>;
    expect(map.size).toBeLessThanOrEqual(4_096);
    expect(table.has("dest-4499", 1_000 + 4_500 * 100)).toBe(true);
    expect(table.has("dest-0", 1_000 + 4_500 * 100)).toBe(false);
  });
});

it("previewing the next hop does not consume one of two equal branches", () => {
  const routes = new LearnedRouteTable();
  for (const hop of ["a", "b"]) routes.learn("dst", hop, 1000, 60, 4);
  const sent = [];
  for (let i = 0; i < 10; i++) {
    const preview = routes.selectNextHop("dst", 1001, () => true, false);
    const used = routes.selectNextHop("dst", 1001, () => true);
    expect(used).toBe(preview);
    sent.push(used);
  }
  expect(sent.filter(h => h === "a")).toHaveLength(5);
});
