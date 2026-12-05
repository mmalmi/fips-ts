import { expect, test } from "@playwright/test";

test("activates wasm-simd128 AEAD synchronously in Chromium", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));

  await page.goto("/");
  await page.waitForFunction(() => !!window.__fipsHarness);

  const res = await page.evaluate(() => window.__fipsHarness.aeadSmokeCheck());
  expect(errors).toEqual([]);
  expect(res.backend).toBe("wasm-simd128");
  expect(res.roundtripOk).toBe(true);
  expect(res.tamperRejected).toBe(true);
});

test("falls back silently to @noble/ciphers when CSP disallows WebAssembly", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));

  // Inject strict CSP without 'wasm-unsafe-eval' on the document response.
  await page.route("**/*", async (route) => {
    const req = route.request();
    if (req.resourceType() !== "document") {
      await route.continue();
      return;
    }
    const response = await route.fetch();
    await route.fulfill({
      response,
      headers: {
        ...response.headers(),
        "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:",
      },
    });
  });

  await page.goto("/");
  await page.waitForFunction(() => !!window.__fipsHarness);

  const res = await page.evaluate(() => window.__fipsHarness.aeadSmokeCheck());
  expect(errors).toEqual([]);
  expect(res.backend).toBe("noble");
  expect(res.roundtripOk).toBe(true);
  expect(res.tamperRejected).toBe(true);
});
