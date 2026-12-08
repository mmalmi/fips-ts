import { expect, test } from "@playwright/test";

test("IndexedDB stores persist identity across concurrent creates and recent peers by scope", async ({ page }) => {
  await page.goto("/");
  const { identities, recentPeers } = await page.evaluate(async ({ idDb, recentDb }) => {
    const [identities, recentPeers] = await Promise.all([
      window.__fipsHarness.concurrentIdentityStoreCreate(idDb),
      window.__fipsHarness.recentPeersStoreRoundTrip(recentDb),
    ]);
    return { identities, recentPeers };
  }, {
    idDb: `fips-identity-race-${crypto.randomUUID()}`,
    recentDb: `fips-recent-peers-${crypto.randomUUID()}`,
  });

  expect(identities.first).toBe(identities.second);
  expect(identities.persisted).toBe(identities.first);
  expect(recentPeers).toEqual({
    persistedPeerCount: 1,
    persistedEndpoint: "192.0.2.1:32112",
    otherScopePeerCount: 0,
    otherIdentityPeerCount: 0,
    clearedPeerCount: 0,
  });
});
