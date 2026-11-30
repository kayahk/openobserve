const { test, expect, request } = require('@playwright/test');
const testLogger = require('../utils/test-logger.js');

// Signs in on its own context: logging out ends a server session, so it must never be the shared one.
test.describe('Native sign-in session', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('the cookie holds no password and logout ends the session @P1 @nativeSession', async ({}, testInfo) => {
    testLogger.testStart(testInfo.title, testInfo.file);
    const baseURL = process.env['ZO_BASE_URL'];
    const org = process.env['ORGNAME'] || 'default';
    const password = process.env['ZO_ROOT_USER_PASSWORD'];

    const browser = await request.newContext({ baseURL });
    const signedIn = await browser.post('/auth/login', {
      data: { name: process.env['ZO_ROOT_USER_EMAIL'], password },
    });
    expect(signedIn.status()).toBe(200);

    const cookie = (await browser.storageState()).cookies.find((c) => c.name === 'auth_tokens');
    expect(cookie, 'sign-in sets the auth cookie').toBeTruthy();
    const tokens = JSON.parse(Buffer.from(cookie.value, 'base64').toString());
    // Native session ids are base62 KSUIDs (config::ider::uuid).
    expect(tokens.access_token).toMatch(/^session [0-9A-Za-z]{27}$/);
    expect(Buffer.from(cookie.value, 'base64').toString()).not.toContain(password);

    const replay = await request.newContext({
      baseURL,
      extraHTTPHeaders: { Cookie: `auth_tokens=${cookie.value}` },
    });
    expect((await replay.get(`/api/${org}/streams`)).status()).toBe(200);

    expect((await browser.get('/config/logout')).status()).toBe(200);
    expect((await replay.get(`/api/${org}/streams`)).status(), 'a signed-out cookie is refused').toBe(401);

    await replay.dispose();
    await browser.dispose();
  });
});
