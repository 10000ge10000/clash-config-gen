import { expect, test } from '@playwright/test';

const baseURL = process.env.UI_BASE_URL || 'https://clash.910501.xyz';

test('生产登录页可用且无前端异常', async ({ page }) => {
  const errors = [];
  const failedRequests = [];
  let sessionReady = false;
  page.on('response', async (response) => {
    if (new URL(response.url()).pathname !== '/api/session' || !response.ok()) return;
    // V2 从会话接口获取登录令牌。只记录接口是否就绪，不将令牌写入测试输出。
    const data = await response.json().catch(() => null);
    sessionReady = data?.authenticated === false && typeof data.csrf_token === 'string' && data.csrf_token.length > 0;
  });
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  page.on('requestfailed', (request) => {
    failedRequests.push(`${request.url()} :: ${request.failure()?.errorText || 'unknown'}`);
  });

  const response = await page.goto(baseURL, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  const v2 = await page.locator('#loginOverlay').count() > 0;
  const form = page.locator(v2 ? '#loginForm' : 'form[action="/sub/auth/login"]');
  if (v2) {
    await expect(page.getByRole('dialog', { name: /Clash Config Gen/ })).toBeVisible();
    await expect.poll(() => sessionReady, { message: 'V2 未获取有效的登录会话' }).toBe(true);
  } else {
    // Streamlit 回滚入口仍使用表单内的 CSRF 字段。
    await expect(page.getByRole('heading', { name: '欢迎回来' })).toBeVisible({ timeout: 30_000 });
    await expect(form.locator('input[name="csrf_token"]')).toHaveAttribute('value', /.+/);
  }
  await expect(form.getByLabel('用户名')).toBeVisible();
  await expect(form.getByLabel('密码', { exact: true })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(form.getByRole('button', { name: v2 ? '登录' : '安全登录', exact: true })).toBeVisible();
  const widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBe(widths.client);
  const applicationFailures = failedRequests.filter(
    (failure) => !failure.startsWith('https://static.cloudflareinsights.com/'),
  );
  const applicationErrors = errors.filter(
    (error) => !(failedRequests.some((failure) => failure.startsWith('https://static.cloudflareinsights.com/'))
      && error === 'Failed to load resource: net::ERR_CONNECTION_CLOSED'),
  );
  expect(applicationFailures).toEqual([]);
  expect(applicationErrors, failedRequests.join('\n')).toEqual([]);
});
