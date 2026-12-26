import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { access, mkdtemp, readFile, rm } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

test.describe.configure({ mode: 'serial' });

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const adminUsername = 'e2e-admin';
const adminPassword = 'E2e-admin-password-2026!';
const temporaryUserPassword = 'E2e-temporary-password-2026!';

let serverProcess;
let serverTempDir;
let baseURL;
let serverOutput = '';

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function availablePort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const address = listener.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  await new Promise((resolve, reject) => listener.close((error) => (error ? reject(error) : resolve())));
  return port;
}

async function waitForHealth(url) {
  let lastError = '服务尚未就绪';
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (serverProcess && serverProcess.exitCode !== null) {
      throw new Error(`FastAPI 提前退出（${serverProcess.exitCode}）：${serverOutput.slice(-4000)}`);
    }
    try {
      const response = await fetch(`${url}/health`, { signal: AbortSignal.timeout(1000) });
      if (response.ok) {
        const body = await response.json();
        if (body && body.status === 'ok') return;
        lastError = `健康检查返回非 ready：${JSON.stringify(body)}`;
      } else {
        lastError = `健康检查 HTTP ${response.status}`;
      }
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await delay(250);
  }
  throw new Error(`FastAPI 健康检查超时：${lastError}\n${serverOutput.slice(-4000)}`);
}

async function startIsolatedServer() {
  serverTempDir = await mkdtemp(path.join(os.tmpdir(), 'clash-config-gen-v2-'));
  const port = await availablePort();
  baseURL = `http://127.0.0.1:${port}`;
  const sourcePath = path.join(repoRoot, 'src');
  const databasePath = path.join(serverTempDir, 'e2e.sqlite3');
  const rulesetPath = path.join(serverTempDir, 'rulesets');
  const cachePath = path.join(serverTempDir, 'ruleset-cache');
  const environment = {
    ...process.env,
    PYTHONPATH: [sourcePath, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter),
    APP_DB_PATH: databasePath,
    RULESET_DIR: rulesetPath,
    RULESET_CACHE_DIR: cachePath,
    RULESET_CACHE_ENABLED: 'false',
    PUBLIC_BASE_URL: baseURL,
    CSRF_SECRET: 'e2e-disposable-csrf-secret-2026-long',
    AUTH_COOKIE_SECURE: 'false',
    ALLOW_REGISTRATION: 'true',
    MIHOMO_VALIDATE_ENABLED: 'false',
    ADMIN_USERNAME: adminUsername,
    ADMIN_PASSWORD: adminPassword,
  };

  serverProcess = spawn(
    process.env.PYTHON || 'python',
    ['-m', 'uvicorn', 'api:app', '--host', '127.0.0.1', '--port', String(port)],
    { cwd: repoRoot, env: environment, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  serverProcess.stdout.on('data', (chunk) => {
    serverOutput = `${serverOutput}${chunk}`.slice(-12000);
  });
  serverProcess.stderr.on('data', (chunk) => {
    serverOutput = `${serverOutput}${chunk}`.slice(-12000);
  });
  await waitForHealth(baseURL);
}

async function stopIsolatedServer() {
  const child = serverProcess;
  serverProcess = undefined;
  if (child && child.exitCode === null && !child.killed) {
    child.kill('SIGTERM');
    await Promise.race([once(child, 'exit'), delay(5000)]);
    if (child.exitCode === null) {
      child.kill();
      await Promise.race([once(child, 'exit'), delay(2000)]);
    }
  }
  if (serverTempDir) {
    const exactTempDir = serverTempDir;
    serverTempDir = undefined;
    await rm(exactTempDir, { recursive: true, force: true });
  }
}

async function waitForSaved(page) {
  await expect.poll(
    () => page.evaluate(() => window.v2State && {
      dirty: window.v2State.dirtyGeneration,
      saved: window.v2State.savedGeneration,
      saveInFlight: window.v2State.saveInFlight,
      globalSaving: window.v2State.globalSaving,
    }),
    { timeout: 15_000, message: 'V2 草稿未在预期时间内保存' },
  ).toEqual({ dirty: expect.any(Number), saved: expect.any(Number), saveInFlight: false, globalSaving: false });
  await expect.poll(
    () => page.evaluate(() => window.v2State && window.v2State.dirtyGeneration === window.v2State.savedGeneration),
    { timeout: 15_000, message: 'V2 草稿代数未收敛' },
  ).toBe(true);
  await expect(page.locator('#draftStatus')).toHaveText('草稿已保存', { timeout: 15_000 });
}

async function state(page, expression) {
  return page.evaluate(expression);
}

async function importMethod(page, method, value) {
  await page.locator(`.method-card[data-method="${method}"]`).click();
  await page.locator('#importInput').fill(value);
  const responsePromise = page.waitForResponse((response) => response.url() === `${baseURL}/api/import`);
  await page.locator('#importBtn').click();
  return responsePromise;
}

function trackPageFailures(page) {
  const pageErrors = [];
  const failedRequests = [];
  const unexpectedResponses = [];
  const expectedResponses = [];
  const expectedConsoleAllowances = new Map();
  const observedConsoleErrors = [];

  function consoleAllowanceKey(status, message) {
    return `${status}\u0000${message}`;
  }

  function resourceStatusConsoleKey(message) {
    const match = /^Failed to load resource: the server responded with a status of (\d{3}) \(/.exec(message);
    return match ? consoleAllowanceKey(Number(match[1]), message) : undefined;
  }

  function consumeConsoleAllowance(allowances, key) {
    const count = allowances.get(key) || 0;
    if (!count) return false;
    if (count === 1) allowances.delete(key);
    else allowances.set(key, count - 1);
    return true;
  }

  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const text = message.text();
    const key = resourceStatusConsoleKey(text);
    if (key && consumeConsoleAllowance(expectedConsoleAllowances, key)) return;
    observedConsoleErrors.push({ key, text });
  });
  page.on('requestfailed', (request) => {
    failedRequests.push(`${request.method()} ${request.url()} :: ${request.failure()?.errorText || 'unknown'}`);
  });
  page.on('response', (response) => {
    if (response.ok()) return;
    const request = response.request();
    const expectedIndex = expectedResponses.findIndex((entry) => entry.match(response, request));
    if (expectedIndex >= 0) {
      const expected = expectedResponses.splice(expectedIndex, 1)[0];
      if (expected.consoleError) {
        const key = consoleAllowanceKey(response.status(), expected.consoleError);
        expectedConsoleAllowances.set(key, (expectedConsoleAllowances.get(key) || 0) + 1);
      }
      return;
    }
    unexpectedResponses.push(`${request.method()} ${response.status()} ${response.url()}`);
  });

  return {
    allowResponse(match, description, consoleError) {
      expectedResponses.push({ match, description, consoleError });
    },
    assertClean() {
      const unmatchedExpectedConsoleAllowances = new Map(expectedConsoleAllowances);
      const unmatchedObservedConsoleErrors = [];
      for (const observed of observedConsoleErrors) {
        if (observed.key && consumeConsoleAllowance(unmatchedExpectedConsoleAllowances, observed.key)) continue;
        unmatchedObservedConsoleErrors.push(observed.text);
      }

      expect(expectedResponses.map((entry) => entry.description)).toEqual([]);
      expect(failedRequests).toEqual([]);
      expect(unexpectedResponses).toEqual([]);
      expect(pageErrors).toEqual([]);
      expect(unmatchedExpectedConsoleAllowances).toEqual(new Map());
      expect(unmatchedObservedConsoleErrors).toEqual([]);
    },
    diagnostics() {
      return {
        pageErrors,
        consoleErrors: observedConsoleErrors.map((entry) => entry.text),
        failedRequests,
        unexpectedResponses,
        expectedResponses,
        expectedConsoleErrors: Array.from(expectedConsoleAllowances.entries()),
      };
    },
  };
}

test.beforeAll(async () => {
  try {
    await startIsolatedServer();
  } catch (error) {
    await stopIsolatedServer();
    throw error;
  }
});

test.afterAll(async () => {
  await stopIsolatedServer();
});

// 生产页面默认不暴露内部状态；测试在页面脚本执行前打开调试开关，
// 让 window.v2State / window.saveChain 可用于断言与驱动保存链。
// 标题含“生产路径”的用例不注入，验证生产环境下调试对象不会暴露。
test.beforeEach(async ({ page }, testInfo) => {
  if (testInfo.title.includes('生产路径')) return;
  await page.addInitScript(() => {
    window.__CCG_DEBUG__ = true;
  });
});

test('V2 真实 FastAPI 工作台端到端流程、隔离持久化与响应式契约', async ({ page }) => {
  test.setTimeout(240_000);
  const tracker = trackPageFailures(page);
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);

  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  expect(await state(page, () => ({ authCsrf: Boolean(window.v2State.authCsrf), csrfToken: Boolean(window.v2State.csrfToken) }))).toEqual({ authCsrf: true, csrfToken: false });
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
  await page.locator('#loginForm button[type="submit"]').click();
  const loginResponse = await loginResponsePromise;
  expect(loginResponse.status(), await loginResponse.text()).toBe(200);
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
  await expect.poll(() => page.evaluate(() => window.v2State.loading), { timeout: 30_000 }).toBe(false);
  expect(await state(page, () => ({
    authenticated: window.v2State.authenticated,
    username: window.v2State.user && window.v2State.user.username,
    loading: window.v2State.loading,
    saveError: window.v2State.saveError,
  }))).toMatchObject({ authenticated: true, username: adminUsername, loading: false, saveError: null });
  await expect(page.locator('#nodeGrid')).toContainText('暂无节点');
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(0);
  const draftSubscriptionUrl = await page.locator('#subUrl').textContent();
  expect(draftSubscriptionUrl).toMatch(new RegExp(`^${baseURL.replace(/[.*+?^${}()|[\\]\\]/g, '\\$&')}/sub/[^\\s]+$`));
  await expect(page.locator('#subscriptionCardStatus')).toHaveText('● 草稿');
  const initialText = await page.locator('body').innerText();
  expect(initialText).not.toMatch(/(?:demo\s+(?:node|yaml|subscription)|fake\s+latency|static\s+subscription)/i);
  expect(initialText).not.toMatch(/运行时延迟\s*[:：]\s*\d+\s*ms/i);

  for (const [tabId, tabName, panelId] of [
    ['#step-tab-1', '导入节点', '#step1'],
    ['#step-tab-2', '节点管理', '#step2'],
    ['#step-tab-3', '规则与全局', '#step3'],
    ['#step-tab-4', '校验与发布', '#step4'],
  ]) {
    const tab = page.locator(tabId);
    await tab.click();
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator(panelId)).toBeVisible();
  }

  await page.locator('#step-tab-1').click();
  const yamlImportResponse = await importMethod(page, 'yaml', `proxies:\n  - name: YAML-Node\n    type: ss\n    server: yaml.example.com\n    port: 443\n    cipher: aes-128-gcm\n    password: yaml-password\n`);
  expect(yamlImportResponse.status(), await yamlImportResponse.text()).toBe(200);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(1, { timeout: 15_000 });
  await expect(page.locator('#nodeGrid')).toContainText('YAML-Node');
  await expect(page.locator('#footerNodeCount')).toHaveText('1');

  const shareImportResponse = await importMethod(page, 'share', 'ss://aes-128-gcm:share-password@share.example.com:8443#Share-Node');
  expect(shareImportResponse.status(), await shareImportResponse.text()).toBe(200);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(2, { timeout: 15_000 });
  await expect(page.locator('#nodeGrid')).toContainText('Share-Node');
  await expect(page.locator('#footerNodeCount')).toHaveText('2');

  const privateImportUrl = 'http://127.0.0.1:9/private-subscription';
  tracker.allowResponse(
    (responseItem, request) => request.method() === 'POST' && responseItem.status() === 400 && responseItem.url() === `${baseURL}/api/import`,
    '预期的私有地址导入拒绝',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  );
  const privateImportResponse = await importMethod(page, 'url', privateImportUrl);
  expect(privateImportResponse.status()).toBe(400);
  await expect(page.locator('.toast').filter({ hasText: 'URL 解析到内网、本机或保留地址，已拒绝服务端访问' }).last()).toBeVisible({ timeout: 15_000 });
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(2);

  await page.locator('#step-tab-2').click();
  await page.locator('#addNodeBtn').click();
  const nodeForm = page.locator('#nodeFormPanel');
  await expect(nodeForm).toBeVisible();
  await expect(nodeForm).toHaveAccessibleName('手动添加节点');
  await expect(nodeForm.getByLabel('协议类型')).toHaveValue('ss');
  await nodeForm.getByLabel('节点名称').fill('Manual-Node');
  await nodeForm.getByLabel('服务器地址').fill('manual.example.com');
  await nodeForm.getByLabel('端口').fill('9443');
  await nodeForm.getByLabel('密码 *', { exact: true }).fill('manual-password');
  await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(3, { timeout: 15_000 });
  await expect(page.locator('#nodeGrid')).toContainText('Manual-Node');

  const manualCard = page.locator('#nodeGrid .node-card').filter({ hasText: 'Manual-Node' }).first();
  await manualCard.getByRole('button', { name: '编辑' }).click();
  await nodeForm.getByRole('button', { name: '编辑原始 YAML' }).click();
  await nodeForm.getByLabel('节点原始 YAML').fill(`name: Manual-Edited\ntype: ss\nserver: manual-edited.example.com\nport: 9444\ncipher: aes-128-gcm\npassword: edited-password\nudp: true\nx-e2e-extra: preserved\n`);
  await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
  await expect(page.locator('#nodeGrid')).toContainText('Manual-Edited');
  expect(await state(page, () => window.v2State.config.proxies.find((node) => node.name === 'Manual-Edited')['x-e2e-extra'])).toBe('preserved');
  await waitForSaved(page);

  await page.locator('#nodeGrid .node-card').filter({ hasText: 'Manual-Edited' }).getByRole('button', { name: '编辑' }).click();
  await nodeForm.getByRole('button', { name: '编辑原始 YAML' }).click();
  expect(await state(page, () => window.v2State.nodeForm.raw)).toBe(true);
  for (const invalidPort of ['true', 'false', '443.0', '443.5']) {
    tracker.allowResponse(
      (responseItem, request) => request.method() === 'POST' && responseItem.status() === 400 && responseItem.url() === `${baseURL}/api/import`,
      `预期非法端口 ${invalidPort} 被拒绝`,
      'Failed to load resource: the server responded with a status of 400 (Bad Request)',
    );
    await nodeForm.getByLabel('节点原始 YAML').fill(`name: Manual-Edited\ntype: ss\nserver: manual-edited.example.com\nport: ${invalidPort}\ncipher: aes-128-gcm\npassword: edited-password\nudp: true\nx-e2e-extra: preserved\n`);
    await expect(nodeForm.getByLabel('节点原始 YAML')).toHaveValue(new RegExp(`port: ${invalidPort.replace('.', '\\.')}`));
    const invalidImport = page.waitForResponse((item) => item.url() === `${baseURL}/api/import`);
    await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
    const invalidImportResponse = await invalidImport;
    expect(invalidImportResponse.status(), await invalidImportResponse.text()).toBe(400);
    await expect(nodeForm.locator('#nodeFormNotice')).toContainText('端口');
    expect(await state(page, () => ({ raw: window.v2State.nodeForm.raw, value: document.querySelector('#nodeRawEditor')?.value || '' }))).toMatchObject({ raw: true });
    expect(await state(page, () => document.querySelector('#nodeRawEditor')?.value || '')).toContain(`port: ${invalidPort}`);
    expect(await state(page, () => window.v2State.config.proxies.find((node) => node.name === 'Manual-Edited').port)).toBe(9444);
  }
  await nodeForm.getByLabel('节点原始 YAML').fill(`name: Manual-Edited\ntype: ss\nserver: manual-edited.example.com\nport: 9444\ncipher: aes-128-gcm\npassword: edited-password\nudp: true\nx-e2e-extra: preserved\n`);
  const restoreImport = page.waitForResponse((item) => item.url() === `${baseURL}/api/import` && item.status() === 200);
  await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
  await restoreImport;
  await expect(page.locator('#nodeGrid')).toContainText('Manual-Edited');

  await page.locator('#nodeGrid .node-card').filter({ hasText: 'Manual-Edited' }).getByRole('button', { name: '上移' }).click();
  const namesAfterReorder = await state(page, () => window.v2State.config.proxies.map((node) => node.name));
  expect(namesAfterReorder).toEqual(['YAML-Node', 'Manual-Edited', 'Share-Node']);
  page.once('dialog', (dialog) => dialog.accept());
  await page.locator('#nodeGrid .node-card').filter({ hasText: 'YAML-Node' }).getByRole('button', { name: '删除' }).click();
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(2);
  await waitForSaved(page);

  await page.locator('#step-tab-3').click();
  const speedSettings = page.locator('#globalSchemaPanel details').filter({ hasText: '测速与性能' }).first();
  await speedSettings.locator('summary').click();
  const tolerance = page.locator('#globalSchemaPanel [data-field-key="url_test_tolerance"]');
  await expect(tolerance).toBeVisible();
  await tolerance.fill('42');
  await tolerance.press('Tab');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.url_test_tolerance)).toBe(42);

  await expect(page.locator('#presetDesktopBtn')).toBeEnabled({ timeout: 5000 });
  await expect(page.locator('#presetRouterBtn')).toBeEnabled({ timeout: 5000 });
  await expect(page.locator('#modeDesktopBtn')).toBeEnabled({ timeout: 5000 });
  await expect(page.locator('#modeRouterBtn')).toBeEnabled({ timeout: 5000 });
  await page.locator('#presetDesktopBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.generation_profile)).toBe('desktop-full');
  await page.locator('#presetRouterBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.generation_profile)).toBe('openclash-router');
  await expect(page.locator('#modeDesktopBtn')).toBeEnabled({ timeout: 5000 });
  await page.locator('#modeDesktopBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#modeRouterBtn')).toBeEnabled({ timeout: 5000 });
  await page.locator('#modeRouterBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => ({
    profile: window.v2State.config.global_config.generation_profile,
    desktop: window.v2State.config.global_config.is_desktop,
  }))).toEqual({ profile: 'openclash-router', desktop: false });

  const ruleSource = page.locator('#ruleSource');
  // lhie1 已并入内置规则，规则源只剩“内置规则”和“无基础规则”两项。
  expect(await ruleSource.locator('option').evaluateAll((options) => options.map((option) => option.value))).toEqual(['dustinwin规则', 'none']);
  await ruleSource.selectOption('none');
  await waitForSaved(page);
  await ruleSource.selectOption('dustinwin规则');
  await waitForSaved(page);

  const providerTargets = page.locator('#providerTargetsPanel');
  await expect(providerTargets).toBeVisible();
  // 基础规则只读预览：不提供逐条修改，切换规则源后内容和省略条数随之变化。
  await expect(providerTargets.locator('select')).toHaveCount(0);
  await expect(providerTargets.locator('.target-row')).toHaveCount(4);
  const totalRules = await state(page, () => window.v2State.ruleCatalog['dustinwin规则'].rules.length);
  expect(totalRules).toBeGreaterThan(4);
  await expect(providerTargets.locator('.flow-omitted')).toHaveAttribute('data-rule-omitted', String(totalRules - 4));

  expect(await page.locator('#ruleTarget option').evaluateAll((options) => options.map((option) => option.value))).not.toContain('no-resolve');
  expect(await page.locator('#rulesetTarget option').evaluateAll((options) => options.map((option) => option.value))).not.toContain('no-resolve');
  await ruleSource.selectOption('none');
  await waitForSaved(page);
  await page.locator('#ruleValue').fill('one.example.test');
  await page.locator('#addRuleBtn').click();
  await waitForSaved(page);
  await page.locator('#ruleValue').fill('two.example.test');
  await page.locator('#addRuleBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toHaveLength(2);
  await page.locator('#ruleList .rule-item').nth(1).getByRole('button', { name: '上移' }).click();
  await waitForSaved(page);
  expect((await state(page, () => window.v2State.config.custom_rules))[0]).toContain('two.example.test');
  await page.locator('#ruleList .rule-item').first().getByRole('button', { name: '删除' }).click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toHaveLength(1);
  await ruleSource.selectOption('dustinwin规则');
  await waitForSaved(page);

  const httpRulesetUrl = 'http://127.0.0.1:9/e2e-rules.list';
  await page.locator('#rulesetAlias').fill('e2e-http');
  await page.locator('#rulesetUrl').fill(httpRulesetUrl);
  await page.locator('#rulesetSaveBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#rulesetPanel .ruleset-name')).toContainText('e2e-http');
  // 保存后 renderAll 会重建表单；为“测试 URL”重新填入当前表单值，确保请求走到后端。
  await page.locator('#rulesetAlias').fill('e2e-http');
  await page.locator('#rulesetUrl').fill(httpRulesetUrl);
  tracker.allowResponse(
    (responseItem, request) => request.method() === 'POST' && responseItem.status() === 400 && responseItem.url() === `${baseURL}/api/ruleset/test-url`,
    '预期的私有地址规则集 URL 拒绝',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  );
  await page.locator('#rulesetTestUrlBtn').click();
  await expect(page.locator('#rulesetMessage')).toContainText('URL 解析到内网、本机或保留地址，已拒绝服务端访问');

  await page.locator('#rulesetFileModeBtn').click();
  await page.locator('#rulesetAlias').fill('e2e-file');
  await page.locator('#rulesetFile').setInputFiles({
    name: 'e2e-file.yaml',
    mimeType: 'text/yaml',
    buffer: Buffer.from('payload:\n  - DOMAIN-SUFFIX,file.example.test\n', 'utf8'),
  });
  await page.locator('#rulesetUploadBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#rulesetPanel .ruleset-name').filter({ hasText: 'e2e-file' })).toHaveCount(1);
  expect(await state(page, () => window.v2State.config.custom_rule_providers['e2e-file'].type)).toBe('http');
  expect(await state(page, () => window.v2State.config.custom_rule_providers['e2e-file'].proxy)).toBe('DIRECT');
  const uploadedProviderPath = await state(page, () => window.v2State.config.custom_rule_providers['e2e-file'].path);
  expect(uploadedProviderPath).toMatch(/^\.\/ruleset\/users\/\d+\/e2e-file--[0-9a-f]{64}\.yaml$/);
  const uploadedPhysicalPath = path.join(serverTempDir, 'rulesets', ...uploadedProviderPath.split('/').slice(2));
  await access(uploadedPhysicalPath);

  await page.locator('#step-tab-4').click();
  await page.locator('#validateBtn').click();
  await expect(page.locator('#validationStatus')).toHaveText('结构检查通过，已跳过 mihomo 内核校验', { timeout: 30_000 });
  await expect(page.locator('#runtimeMihomo')).toHaveText('mihomo 已跳过校验');
  await expect(page.locator('#checkResults')).toContainText('仅完成结构检查');
  await expect(page.locator('#checkResults')).toBeVisible();
  await expect(page.locator('#checkResults')).toHaveClass(/show/);
  const validationChecks = await state(page, () => window.v2State.validation && window.v2State.validation.checks);
  expect(Array.isArray(validationChecks)).toBe(true);
  await expect(page.locator('#checkResults > .check-item, #checkResults > .check-empty')).toHaveCount(validationChecks.length ? validationChecks.length : 1);
  await expect(page.locator('#yamlWrap')).toHaveClass(/show/);
  await expect(page.locator('#validationStats')).not.toBeEmpty();
  await expect(page.locator('#publishDiff')).toHaveClass(/show/);

  const downloadPromise = page.waitForEvent('download');
  await page.locator('#downloadYamlBtn').click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe('config.yaml');
  const downloadedPath = await download.path();
  expect(downloadedPath).toBeTruthy();
  const downloadedYaml = await readFile(downloadedPath, 'utf8');
  await expect(page.locator('#yamlMeta')).toHaveText(`${Buffer.byteLength(downloadedYaml, 'utf8')} bytes`);
  expect(downloadedYaml.trim().length).toBeGreaterThan(0);
  expect(downloadedYaml).toContain('proxies:');

  await page.locator('#publishBtn').click();
  await expect(page.locator('#subscriptionCardStatus')).toHaveText('● 已发布', { timeout: 30_000 });
  const publishedUrl = await page.locator('#subUrl').textContent();

  // 已发布才有二维码：默认内容为订阅链接，相机模式与一键导入使用 clash:// 深链；关闭弹层后移除。
  const qrText = () => page.locator('#subQr path').getAttribute('d');
  const qrFor = (text) => page.evaluate((value) => {
    const qr = window.ClashQr.encode(value);
    return qr.modules.flatMap((row, y) => row.flatMap((dark, x) => (dark ? [`M${x + 4} ${y + 4}h1v1h-1z`] : []))).join('');
  }, text);
  const deepLink = `clash://install-config?url=${encodeURIComponent(publishedUrl)}&name=e2e-admin`;
  await page.locator('#subMenuBtn').click();
  await expect(page.locator('#subQrEmpty')).toBeHidden();
  expect(await qrText()).toBe(await qrFor(publishedUrl));
  await expect(page.locator('#subOpenApp')).toHaveAttribute('href', deepLink);
  await page.locator('#subQrCameraBtn').click();
  await expect(page.locator('#subQrCameraBtn')).toHaveAttribute('aria-pressed', 'true');
  expect(await qrText()).toBe(await qrFor(deepLink));
  await page.locator('#subQrAppBtn').click();
  await page.keyboard.press('Escape');
  await expect(page.locator('#subQr svg')).toHaveCount(0);
  expect(publishedUrl).toMatch(new RegExp(`^${baseURL.replace(/[.*+?^${}()|[\\]\\]/g, '\\$&')}/sub/[^\\s]+$`));
  const publishedSubscription = await page.evaluate(async (url) => {
    const subscriptionResponse = await fetch(url);
    return {
      status: subscriptionResponse.status,
      contentType: subscriptionResponse.headers.get('content-type') || '',
      body: await subscriptionResponse.text(),
    };
  }, publishedUrl);
  expect(publishedSubscription.status).toBe(200);
  expect(publishedSubscription.contentType).toMatch(/yaml/i);
  expect(publishedSubscription.body).toContain('proxies:');
  expect(publishedSubscription.body).not.toMatch(/<html|<!doctype/i);
  expect(publishedSubscription.body).toContain('e2e-file');
  const privateProviderBlock = publishedSubscription.body.match(/  e2e-file:\n([\s\S]*?)(?=\n  [A-Za-z0-9_-]+:|\n[^ ]|$)/);
  expect(privateProviderBlock).toBeTruthy();
  expect(privateProviderBlock[1]).toContain('proxy: DIRECT');
  const privateRulesetUrlMatch = publishedSubscription.body.match(/url:\s*(https?:\/\/[^\s"']+\/ruleset\/user\/[^\s"']+)/);
  expect(privateRulesetUrlMatch).toBeTruthy();
  const privateRulesetResponse = await page.evaluate(async (url) => {
    const rulesetResponse = await fetch(url);
    return { status: rulesetResponse.status, body: await rulesetResponse.text() };
  }, privateRulesetUrlMatch[1]);
  expect(privateRulesetResponse.status).toBe(200);
  expect(privateRulesetResponse.body).toContain('file.example.test');

  await page.locator('#step-tab-3').click();
  await page.getByRole('button', { name: '移除规则集 e2e-file' }).click();
  await waitForSaved(page);
  await expect(page.locator('#rulesetPanel .ruleset-name').filter({ hasText: 'e2e-file' })).toHaveCount(0);
  expect(await state(page, () => Object.prototype.hasOwnProperty.call(window.v2State.config.custom_rule_providers, 'e2e-file'))).toBe(false);
  await expect(page.locator('#rulesetMessage')).toContainText('发布后清理旧版本');
  await access(uploadedPhysicalPath);
  await page.locator('#step-tab-4').click();
  await expect(page.locator('#validationStatus')).toHaveText('尚未校验');
  await expect(page.locator('#runtimeMihomo')).toHaveText('mihomo 尚未校验');
  await page.locator('#validateBtn').click();
  await expect(page.locator('#validationStatus')).toHaveText('结构检查通过，已跳过 mihomo 内核校验', { timeout: 30_000 });
  await page.locator('#publishBtn').click();
  await expect(page.locator('#subscriptionCardStatus')).toHaveText('● 已发布', { timeout: 30_000 });
  await expect.poll(async () => {
    try {
      await access(uploadedPhysicalPath);
      return true;
    } catch {
      return false;
    }
  }).toBe(false);

  const oldSubscriptionUrl = publishedUrl;
  page.once('dialog', (dialog) => dialog.accept());
  await page.locator('#subMenuBtn').click();
  await page.locator('#resetTokenBtn').click();
  await expect.poll(() => page.locator('#subUrl').textContent(), { timeout: 15_000 }).not.toBe(oldSubscriptionUrl);
  const newSubscriptionUrl = await page.locator('#subUrl').textContent();
  expect(newSubscriptionUrl).not.toBe(oldSubscriptionUrl);
  tracker.allowResponse(
    (responseItem, request) => request.method() === 'GET' && responseItem.status() === 404 && responseItem.url() === oldSubscriptionUrl,
    '预期的旧订阅 Token 失效',
    'Failed to load resource: the server responded with a status of 404 (Not Found)',
  );
  const oldSubscription = await page.evaluate(async (url) => {
    const subscriptionResponse = await fetch(url);
    return { status: subscriptionResponse.status, body: await subscriptionResponse.text() };
  }, oldSubscriptionUrl);
  expect(oldSubscription.status).not.toBe(200);
  const newSubscription = await page.evaluate(async (url) => {
    const subscriptionResponse = await fetch(url);
    return {
      status: subscriptionResponse.status,
      contentType: subscriptionResponse.headers.get('content-type') || '',
      body: await subscriptionResponse.text(),
    };
  }, newSubscriptionUrl);
  expect(newSubscription.status).toBe(200);
  expect(newSubscription.contentType).toMatch(/yaml/i);
  expect(newSubscription.body).toContain('proxies:');

  await expect(page.locator('#adminPanelHost .admin-list .admin-name')).toContainText(adminUsername, { timeout: 15_000 });
  const temporaryUsername = `e2e-user-${Date.now()}`;
  await page.locator('#adminUsername').fill(temporaryUsername);
  await page.locator('#adminPassword').fill(temporaryUserPassword);
  await page.locator('#adminCreateForm').getByRole('button', { name: '创建用户' }).click();
  const temporaryRow = page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first();
  await expect(temporaryRow).toContainText('普通用户 · 已启用', { timeout: 15_000 });
  await temporaryRow.getByRole('button', { name: '停用' }).click();
  await expect.poll(() => temporaryRow.textContent(), { timeout: 15_000 }).toContain('普通用户 · 已停用');
  await page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first().getByRole('button', { name: '启用' }).click();
  await expect.poll(
    () => page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first().textContent(),
    { timeout: 15_000 },
  ).toContain('普通用户 · 已启用');
  await page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first().getByRole('button', { name: '重置 Token' }).click();
  await expect(page.locator('#adminPanelHost .admin-result')).toContainText('临时订阅 URL：', { timeout: 15_000 });
  await page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first().getByRole('button', { name: '删除' }).click();
  await expect(page.getByRole('button', { name: '确认删除' })).toBeVisible();
  await page.getByRole('button', { name: '确认删除' }).click();
  await expect(page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername })).toHaveCount(0, { timeout: 15_000 });
  const listedUsers = await page.evaluate(async () => (await (await fetch('/api/users')).json()).users);
  expect(listedUsers.some((user) => user.username === temporaryUsername)).toBe(false);

  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(2, { timeout: 15_000 });
  await expect(page.locator('#nodeGrid')).toContainText('Manual-Edited');
  await expect(page.locator('#nodeGrid')).toContainText('Share-Node');
  await expect(page.locator('#subUrl')).toHaveText(newSubscriptionUrl);
  await page.locator('#step-tab-3').click();
  await expect(page.locator('#ruleSource')).toHaveValue('dustinwin规则');
  await page.locator('#globalSchemaPanel details').filter({ hasText: '测速与性能' }).first().locator('summary').click();
  await expect(page.locator('#globalSchemaPanel [data-field-key="url_test_tolerance"]')).toHaveValue('42');
  expect(await state(page, () => ({
    customRules: window.v2State.config.custom_rules,
    providers: window.v2State.config.custom_rule_providers,
    profile: window.v2State.config.global_config.generation_profile,
    desktop: window.v2State.config.global_config.is_desktop,
  }))).toMatchObject({
    customRules: [expect.stringContaining('one.example.test')],
    profile: 'openclash-router',
    desktop: false,
  });
  expect(await state(page, () => Object.prototype.hasOwnProperty.call(window.v2State.config.custom_rule_providers, 'e2e-file'))).toBe(false);
  expect(await state(page, () => Object.prototype.hasOwnProperty.call(window.v2State.config.custom_rule_providers, 'e2e-http'))).toBe(true);
  expect(await state(page, () => window.v2State.config.global_config.url_test_tolerance)).toBe(42);

  await page.locator('#step-tab-4').click();
  await page.setViewportSize({ width: 390, height: 844 });
  const dimensions = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(dimensions.scrollWidth).toBeLessThanOrEqual(dimensions.clientWidth);
  await expect(page.locator('#workspaceNav')).toBeVisible();
  await expect(page.locator('#validateBtn')).toBeVisible();
  // 订阅入口在顶栏：窄屏弹层不得溢出视口，点外部收起。
  await expect(page.locator('#resetTokenBtn')).toBeHidden();
  await page.locator('#subMenuBtn').click();
  await expect(page.locator('#resetTokenBtn')).toBeVisible();
  const popoverBox = await page.locator('#subPopover').boundingBox();
  expect(popoverBox.x).toBeGreaterThanOrEqual(0);
  expect(popoverBox.x + popoverBox.width).toBeLessThanOrEqual(dimensions.clientWidth);
  await page.mouse.click(5, 500);
  await expect(page.locator('#resetTokenBtn')).toBeHidden();

  tracker.assertClean();
});

test('V2 移除文件规则集只保存草稿并保留待发布清理版本', async ({ page }) => {
  test.setTimeout(60_000);
  const tracker = trackPageFailures(page);
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
  await page.locator('#loginForm button[type="submit"]').click();
  const loginResponse = await loginResponsePromise;
  expect(loginResponse.status(), await loginResponse.text()).toBe(200);
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
  await page.locator('#step-tab-3').click();
  await page.locator('#rulesetFileModeBtn').click();
  await page.locator('#rulesetAlias').fill('e2e-delete-failure');
  await page.locator('#rulesetFile').setInputFiles({
    name: 'e2e-delete-failure.yaml',
    mimeType: 'text/yaml',
    buffer: Buffer.from('payload:\n  - DOMAIN-SUFFIX,delete-failure.example.test\n', 'utf8'),
  });
  const uploadResponsePromise = page.waitForResponse((uploadResponse) => uploadResponse.url() === `${baseURL}/api/ruleset/upload`);
  await page.locator('#rulesetUploadBtn').click();
  const uploadResponse = await uploadResponsePromise;
  expect(uploadResponse.status(), await uploadResponse.text()).toBe(200);
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rule_providers['e2e-delete-failure'].type)).toBe('http');

  const providerPath = await state(page, () => window.v2State.config.custom_rule_providers['e2e-delete-failure'].path);
  const physicalPath = path.join(serverTempDir, 'rulesets', ...providerPath.split('/').slice(2));
  await access(physicalPath);
  let deleteCalls = 0;
  await page.route(`${baseURL}/api/ruleset/delete`, async (route) => {
    deleteCalls += 1;
    await route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ ok: false, error: '不应调用旧删除接口' }),
    });
  });
  await page.getByRole('button', { name: '移除规则集 e2e-delete-failure' }).click();
  await waitForSaved(page);
  await expect(page.locator('#rulesetMessage')).toContainText('发布后清理旧版本');
  expect(await state(page, () => Object.prototype.hasOwnProperty.call(window.v2State.config.custom_rule_providers, 'e2e-delete-failure'))).toBe(false);
  await access(physicalPath);
  expect(deleteCalls).toBe(0);
  await page.unroute(`${baseURL}/api/ruleset/delete`);
  tracker.assertClean();
});

test('V2 节点字段表单往返保留 Reality、传输容器和高级嵌套字段', async ({ page }) => {
  test.setTimeout(120_000);
  const tracker = trackPageFailures(page);
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
  await page.locator('#loginForm button[type="submit"]').click();
  expect((await loginResponsePromise).status()).toBe(200);
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });

  const advancedYaml = `proxies:
  - name: VLESS-Reality-No-Flow
    type: vless
    server: reality.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    tls: true
    network: tcp
    reality-opts:
      public-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA
      short-id: 1234abcd
    x-advanced:
      nested:
        keep: true
  - name: VMess-WS-Roundtrip
    type: vmess
    server: ws.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174001
    alterId: 0
    cipher: auto
    network: ws
    ws-opts:
      path: /socket
      headers:
        Host: cdn.example.com
  - name: VMess-gRPC-Roundtrip
    type: vmess
    server: grpc-vmess.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174004
    alterId: 0
    cipher: auto
    network: grpc
    grpc-opts:
      grpc-service-name: vmess-tunnel
  - name: SS-Plugin-Roundtrip
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-128-gcm
    password: ss-password
    plugin: obfs
    plugin-opts:
      mode: tls
      host: cdn.example.com
  - name: VLESS-H2-Roundtrip
    type: vless
    server: h2.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174002
    network: h2
    h2-opts:
      path: /h2
      host: [h2.example.com]
  - name: Trojan-gRPC-Roundtrip
    type: trojan
    server: grpc.example.com
    port: 443
    password: trojan-password
    network: grpc
    grpc-opts:
      grpc-service-name: tunnel
  - name: Hysteria2-QUIC-Roundtrip
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: hy2-password
    up: 50 Mbps
    down: 100 Mbps
    hop-interval: 30
    quic-params:
      initial-stream-receive-window: 123456
      max-stream-receive-window: 234567
      initial-connection-receive-window: 345678
      max-connection-receive-window: 456789
  - name: TUIC-Roundtrip
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174003
    password: tuic-password
    congestion-controller: bbr
    alpn: [h3]
    udp-relay-mode: native
    heartbeat-interval: 10000
`;
  await page.locator('#step-tab-1').click();
  const importResponse = await importMethod(page, 'yaml', advancedYaml);
  expect(importResponse.status(), await importResponse.text()).toBe(200);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(10, { timeout: 15_000 });

  await page.locator('#step-tab-2').click();
  const names = [
    'VLESS-Reality-No-Flow',
    'VMess-WS-Roundtrip',
    'VMess-gRPC-Roundtrip',
    'SS-Plugin-Roundtrip',
    'VLESS-H2-Roundtrip',
    'Trojan-gRPC-Roundtrip',
    'Hysteria2-QUIC-Roundtrip',
    'TUIC-Roundtrip',
  ];
  for (const name of names) {
    const card = page.locator('#nodeGrid .node-card').filter({ hasText: name }).first();
    await card.getByRole('button', { name: '编辑' }).click();
    await expect(page.locator('#nodeFormPanel')).toBeVisible();
    await page.locator('#nodeFormPanel').getByRole('button', { name: '保存节点草稿' }).click();
    await expect(page.locator('#nodeGrid .node-card').filter({ hasText: name })).toHaveCount(1);
  }
  await waitForSaved(page);
  expect(await state(page, () => {
    const nodes = Object.fromEntries(window.v2State.config.proxies.map((node) => [node.name, node]));
    return {
      reality: nodes['VLESS-Reality-No-Flow']['reality-opts'],
      advanced: nodes['VLESS-Reality-No-Flow']['x-advanced'],
      ws: nodes['VMess-WS-Roundtrip']['ws-opts'],
      vmessGrpc: nodes['VMess-gRPC-Roundtrip']['grpc-opts'],
      ssPlugin: {
        plugin: nodes['SS-Plugin-Roundtrip'].plugin,
        options: nodes['SS-Plugin-Roundtrip']['plugin-opts'],
      },
      h2: nodes['VLESS-H2-Roundtrip']['h2-opts'],
      grpc: nodes['Trojan-gRPC-Roundtrip']['grpc-opts'],
      quic: nodes['Hysteria2-QUIC-Roundtrip']['quic-params'],
      tuic: {
        relay: nodes['TUIC-Roundtrip']['udp-relay-mode'],
        heartbeat: nodes['TUIC-Roundtrip']['heartbeat-interval'],
      },
    };
  })).toEqual({
    reality: { 'public-key': 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA', 'short-id': '1234abcd' },
    advanced: { nested: { keep: true } },
    ws: { path: '/socket', headers: { Host: 'cdn.example.com' } },
    vmessGrpc: { 'grpc-service-name': 'vmess-tunnel' },
    ssPlugin: {
      plugin: 'obfs',
      options: { mode: 'tls', host: 'cdn.example.com' },
    },
    h2: { path: '/h2', host: ['h2.example.com'] },
    grpc: { 'grpc-service-name': 'tunnel' },
    quic: {
      'initial-stream-receive-window': 123456,
      'max-stream-receive-window': 234567,
      'initial-connection-receive-window': 345678,
      'max-connection-receive-window': 456789,
    },
      tuic: { relay: 'native', heartbeat: 10000 },
  });
  expect(await state(page, () => window.v2State.config.proxies.find((node) => node.name === 'SS-Plugin-Roundtrip').network)).toBeUndefined();
  tracker.assertClean();
});

test('V2 修补回归：新增节点默认值、smux/链式代理、MATCH 规则与预设模式同步', async ({ page }) => {
  test.setTimeout(150_000);
  const tracker = trackPageFailures(page);
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
  await page.locator('#loginForm button[type="submit"]').click();
  expect((await loginResponsePromise).status()).toBe(200);
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });

  await page.locator('#step-tab-2').click();

  // --- 1. 新增 vmess 节点：TLS 默认勾选（schema default，不再被空回填覆盖） ---
  async function openManualForm(protocol) {
    await page.locator('#addNodeBtn').click();
    await page.locator('#nodeProtocolSelect').selectOption(protocol);
    await expect(page.locator('#nodeFormPanel')).toBeVisible();
  }
  function fieldControl(key) {
    return page.locator(`#nodeSchemaFields [data-field-key="${key}"]`);
  }

  await openManualForm('vmess');
  expect(await fieldControl('node_tls').isChecked()).toBe(true);
  await fieldControl('node_name').fill('Default-TLS-VMess');
  await fieldControl('node_server').fill('tls.example.com');
  await fieldControl('node_uuid').fill('123e4567-e89b-12d3-a456-426614174010');
  // --- 2. smux 与链式代理字段出现在表单并可配置 ---
  await fieldControl('enable_smux').check();
  await fieldControl('smux_protocol').selectOption('yamux');
  // vmess 的 Brutal 默认关闭，手动勾选并填写速率。
  expect(await fieldControl('smux_brutal_enabled').isChecked()).toBe(false);
  await expect(fieldControl('smux_brutal_enabled')).toBeVisible();
  await fieldControl('smux_brutal_enabled').click();
  await expect(fieldControl('smux_brutal_up')).toBeVisible();
  await fieldControl('smux_brutal_up').fill('200');
  await fieldControl('use_dialer_proxy').check();
  await expect(fieldControl('dialer_proxy_name')).toBeVisible();
  await fieldControl('dialer_proxy_name').fill('Default-TLS-VMess-Chain');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Default-TLS-VMess' })).toHaveCount(1, { timeout: 15_000 });

  // 链式上游节点（trojan），供 datalist 候选与 dialer-proxy 引用
  await openManualForm('trojan');
  await fieldControl('node_name').fill('Default-TLS-VMess-Chain');
  await fieldControl('node_server').fill('chain.example.com');
  await fieldControl('node_password').fill('chain-password');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Default-TLS-VMess-Chain' })).toHaveCount(1, { timeout: 15_000 });

  await openManualForm('trusttunnel');
  expect(await fieldControl('trusttunnel_skip_cert_verify').isChecked()).toBe(false);
  await fieldControl('trusttunnel_quic').check();
  await expect(fieldControl('trusttunnel_alpn')).toHaveValue('h3');
  await fieldControl('trusttunnel_quic').uncheck();
  await expect(fieldControl('trusttunnel_alpn')).toHaveValue('h2');
  await page.locator('#cancelNodeBtn').click();

  // --- 3. 新增 anytls：跳过证书验证默认勾选 ---
  await openManualForm('anytls');
  expect(await fieldControl('anytls_skip_cert_verify').isChecked()).toBe(true);
  expect(await fieldControl('anytls_sni').inputValue()).toBe('www.bing.com');
  await page.locator('#cancelNodeBtn').click();

  // --- 4. 新增 hysteria2：端口跳跃默认勾选 ---
  await openManualForm('hysteria2');
  expect(await fieldControl('enable_port_hopping').isChecked()).toBe(true);
  expect(await fieldControl('hy2_sni').inputValue()).toBe('www.bing.com');
  await page.locator('#cancelNodeBtn').click();

  await waitForSaved(page);
  expect(await state(page, () => {
    const nodes = Object.fromEntries(window.v2State.config.proxies.map((node) => [node.name, node]));
    const manual = nodes['Default-TLS-VMess'];
    return {
      tls: manual.tls,
      udp: manual.udp,
      smux: manual.smux,
      dialer: manual['dialer-proxy'],
      sourceName: manual._source_name,
    };
  })).toEqual({
    tls: true,
    udp: true,
    smux: { enabled: true, protocol: 'yamux', 'max-connections': 4, 'brutal-opts': { enabled: true, up: '200 Mbps', down: '100 Mbps' } },
    dialer: 'Default-TLS-VMess-Chain',
    sourceName: '手动添加',
  });

  // --- 3b. vless 的 Brutal 默认关闭（防止非 Linux 客户端握手报错） ---
  await openManualForm('vless');
  await fieldControl('enable_smux').click();
  await expect(fieldControl('smux_brutal_enabled')).toBeVisible();
  expect(await fieldControl('smux_brutal_enabled').isChecked()).toBe(false);
  await page.locator('#cancelNodeBtn').click();

  // --- 5. MATCH 兜底规则：值为空合法，生成两段 MATCH,target ---
  await page.locator('#step-tab-3').click();
  await page.locator('#ruleType').selectOption('MATCH');
  await expect(page.locator('#ruleValue')).toBeDisabled();
  await page.locator('#ruleTarget').fill('Proxy');
  await page.locator('#addRuleBtn').click();
  // MATCH 不进普通规则列表，固定显示在兜底分区。
  await expect(page.locator('#ruleList .rule-item').filter({ hasText: 'MATCH' })).toHaveCount(0);
  await expect(page.locator('#ruleFallback .rule-target')).toHaveText('→ Proxy');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toContain('MATCH,Proxy');

  // --- 6. 规则目标支持手动输入自定义策略名 ---
  await page.locator('#ruleType').selectOption('DOMAIN-SUFFIX');
  await page.locator('#ruleValue').fill('manual-target.example.com');
  await page.locator('#ruleTarget').fill('自定义策略组');
  await page.locator('#addRuleBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toContain('DOMAIN-SUFFIX,manual-target.example.com,自定义策略组');

  // --- 7. 路由器模式下点完整客户端预设：模式同步切回桌面 ---
  await page.locator('#modeRouterBtn').click();
  await expect.poll(() => state(page, () => window.v2State.config.global_config.is_desktop), { timeout: 10_000 }).toBe(false);
  await page.locator('#presetDesktopBtn').click();
  await expect.poll(() => state(page, () => ({
    isDesktop: window.v2State.config.global_config.is_desktop,
    profile: window.v2State.config.global_config.generation_profile,
    enableDns: window.v2State.config.global_config.enable_dns,
    enableTun: window.v2State.config.global_config.enable_tun,
  })), { timeout: 10_000 }).toEqual({
    isDesktop: true,
    profile: 'desktop-full',
    enableDns: true,
    enableTun: true,
  });

  // --- 8. raw 模式输出真 YAML 且保存不假失败（reality 无 short-id 的导入节点） ---
  await page.locator('#step-tab-1').click();
  const realityYaml = `proxies:
  - name: Reality-No-ShortId
    type: vless
    server: reality2.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174020
    tls: true
    flow: xtls-rprx-vision
    reality-opts:
      public-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA`;
  const realityImport = await importMethod(page, 'yaml', realityYaml);
  expect(realityImport.status(), await realityImport.text()).toBe(200);
  await page.locator('#step-tab-2').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Reality-No-ShortId' })).toHaveCount(1, { timeout: 15_000 });
  const card = page.locator('#nodeGrid .node-card').filter({ hasText: 'Reality-No-ShortId' }).first();
  await card.getByRole('button', { name: '编辑' }).click();
  await expect(page.locator('#nodeFormPanel')).toBeVisible();
  await page.locator('#toggleRawNodeBtn').click();
  const rawText = await page.locator('#nodeRawEditor').inputValue();
  expect(rawText).toContain('name: Reality-No-ShortId');
  expect(rawText).toContain('reality-opts:');
  expect(rawText).not.toContain('"reality-opts"');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Reality-No-ShortId' })).toHaveCount(1);
  await waitForSaved(page);
  expect(await state(page, () => {
    const node = window.v2State.config.proxies.find((item) => item.name === 'Reality-No-ShortId');
    return { flow: node.flow, reality: node['reality-opts'] };
  })).toEqual({ flow: 'xtls-rprx-vision', reality: { 'public-key': 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA' } });

  tracker.assertClean();
});

test('V2 后续增强回归：拖拽排序、上传恢复、ALPN 多值、TUIC SNI 与发布名单', async ({ page }) => {
  test.setTimeout(150_000);
  const tracker = trackPageFailures(page);
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  // 注册输入框带格式约束提示
  await expect(page.locator('#registerTabBtn')).toBeVisible();
  const usernameInput = page.locator('#registerForm input[name="username"]');
  expect(await usernameInput.getAttribute('minlength')).toBe('3');
  expect(await page.locator('#registerForm input[name="password"]').getAttribute('minlength')).toBe('8');
  await page.locator('#loginTabBtn').click();
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
  await page.locator('#loginForm button[type="submit"]').click();
  expect((await loginResponsePromise).status()).toBe(200);
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });

  // serial 模式下前面用例共用 admin 草稿；先清空，保证节点索引可预期。
  // 必须等 bootstrap 拉完 /api/config 再清，否则会被随后的渲染覆盖回服务器数据。
  await page.waitForFunction(
    () => window.v2State && window.v2State.authenticated && !window.v2State.loading,
    null,
    { timeout: 15_000 },
  );
  // 走产品自身的保存链（markDirty + flushDraftSave），避免裸 fetch 与 reload 竞态。
  const resetState = await page.evaluate(async () => {
    const before = window.v2State.config.proxies.length;
    window.v2State.config.proxies = [];
    window.v2State.config.custom_rules = [];
    window.v2State.config.custom_rule_providers = {};
    window.saveChain.markDirty();
    await window.saveChain.flushDraftSave();
    await new Promise((resolve) => setTimeout(resolve, 300));
    return {
      before,
      afterLocal: window.v2State.config.proxies.length,
      dirty: window.v2State.dirtyGeneration,
      saved: window.v2State.savedGeneration,
      saveInFlight: window.v2State.saveInFlight,
    };
  });
  console.log('resetState:', JSON.stringify(resetState));
  expect(resetState.afterLocal).toBe(0);
  expect(resetState.saved).toBe(resetState.dirty);

  // --- 1. 导入含 ALPN 数组与自定义 SNI 的节点 ---
  await page.locator('#step-tab-1').click();
  const hybridYaml = [
    'proxies:',
    '  - name: Hybrid-First',
    '    type: hysteria2',
    '    server: hybrid.example.com',
    '    port: 443',
    '    password: pw',
    '    alpn: [h3, h3-29]',
    '  - name: TUIC-CustomSni',
    '    type: tuic',
    '    server: tuic-cs.example.com',
    '    port: 443',
    '    uuid: 123e4567-e89b-12d3-a456-426614174030',
    '    password: pw',
    '    sni: custom.sni.example.com',
    '  - name: Hybrid-Third',
    '    type: ss',
    '    server: third.example.com',
    '    port: 8388',
    '    cipher: aes-128-gcm',
    '    password: pw',
  ].join('\n');
  const importResponse = await importMethod(page, 'yaml', hybridYaml);
  expect(importResponse.status(), await importResponse.text()).toBe(200);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(3, { timeout: 15_000 });

  // --- 2. ALPN 数组与 TUIC SNI 编辑往返不丢失 ---
  await page.locator('#step-tab-2').click();
  const hybridCard = page.locator('#nodeGrid .node-card').filter({ hasText: 'Hybrid-First' }).first();
  await hybridCard.getByRole('button', { name: '编辑' }).click();
  await expect(page.locator('#nodeFormPanel')).toBeVisible();
  expect(await page.locator('[data-field-key="hy2_alpn"]').inputValue()).toBe('h3,h3-29');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Hybrid-First' })).toHaveCount(1);

  const tuicCard = page.locator('#nodeGrid .node-card').filter({ hasText: 'TUIC-CustomSni' }).first();
  await tuicCard.getByRole('button', { name: '编辑' }).click();
  await expect(page.locator('#nodeFormPanel')).toBeVisible();
  expect(await page.locator('[data-field-key="tuic_sni"]').inputValue()).toBe('custom.sni.example.com');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'TUIC-CustomSni' })).toHaveCount(1);
  await waitForSaved(page);
  expect(await state(page, () => {
    const nodes = Object.fromEntries(window.v2State.config.proxies.map((node) => [node.name, node]));
    return { alpn: nodes['Hybrid-First'].alpn, sni: nodes['TUIC-CustomSni'].sni };
  })).toEqual({ alpn: ['h3', 'h3-29'], sni: 'custom.sni.example.com' });

  // --- 3. 拖拽排序（HTML5 DnD 事件）---
  // 先把表单编辑的保存链冲刷完毕，避免防抖窗口内编辑响应与拖拽交错。
  await state(page, () => window.saveChain.flushDraftSave());
  const dragTrace = await page.evaluate(() => {
    window.__dragTrace = [];
    const cards = document.querySelectorAll('#nodeGrid .node-card');
    const from = cards[2]; // Hybrid-Third
    const to = cards[0];   // 拖到第一位
    ['dragstart', 'dragover', 'drop'].forEach((type) => {
      from.addEventListener(type, () => window.__dragTrace.push('from:' + type));
      to.addEventListener(type, () => window.__dragTrace.push('to:' + type));
    });
    const dataTransfer = new DataTransfer();
    from.dispatchEvent(new DragEvent('dragstart', { bubbles: true, dataTransfer }));
    const afterStart = window.v2State.config.proxies.map((node) => node.name);
    to.dispatchEvent(new DragEvent('dragover', { bubbles: true, cancelable: true, dataTransfer }));
    to.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer }));
    from.dispatchEvent(new DragEvent('dragend', { bubbles: true, dataTransfer }));
    return {
      trace: window.__dragTrace,
      order: Array.from(cards).map((card) => card.dataset.index),
      namesAtStart: afterStart,
      namesAfterDrop: window.v2State.config.proxies.map((node) => node.name),
      dirty: window.v2State.dirtyGeneration,
      saved: window.v2State.savedGeneration,
    };
  });
  expect(dragTrace.trace).toContain('to:drop');
  expect(dragTrace.namesAfterDrop[0]).toBe('Hybrid-Third');
  // 保存链是防抖+单飞队列，轮询等待最终顺序收敛而非瞬时快照。
  await expect.poll(
    () => state(page, () => window.v2State.config.proxies.map((node) => node.name)),
    { timeout: 20_000, message: '拖拽排序未在保存链收敛后保持' },
  ).toEqual(['Hybrid-Third', 'Hybrid-First', 'TUIC-CustomSni']);
  await waitForSaved(page);

  // --- 4. 上传配置文件恢复（setInputFiles）---
  await page.locator('#step-tab-1').click();
  const uploadYaml = ['proxies:', '  - name: Restored-By-Upload', '    type: ss', '    server: upload.example.com', '    port: 8388', '    cipher: aes-128-gcm', '    password: pw'].join('\n');
  const uploadPromise = page.waitForResponse((uploadResponse) => uploadResponse.url() === `${baseURL}/api/import`);
  await page.locator('#uploadConfigInput').setInputFiles({
    name: 'old-config.yaml',
    mimeType: 'text/yaml',
    buffer: Buffer.from(uploadYaml, 'utf-8'),
  });
  expect((await uploadPromise).status()).toBe(200);
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Restored-By-Upload' })).toHaveCount(1, { timeout: 15_000 });

  // --- 5. 校验返回发布差异节点名单 ---
  await page.locator('#step-tab-4').click();
  const validatePromise = page.waitForResponse((validateResponse) => validateResponse.url() === `${baseURL}/api/validate`);
  await page.locator('#validateBtn').click();
  const validateResponse = await validatePromise;
  expect(validateResponse.status()).toBe(200);
  const validatePayload = await validateResponse.json();
  expect(validatePayload.publish_diff.added_proxies).toEqual(
    expect.arrayContaining(['Hybrid-First', 'TUIC-CustomSni', 'Hybrid-Third', 'Restored-By-Upload']),
  );

  tracker.assertClean();
});

test('V2 会话与可访问性回归：375px 视口、节点表单竞态、退出清空与会话过期重登', async ({ page }) => {
  test.setTimeout(180_000);
  const tracker = trackPageFailures(page);
  const noHorizontalScroll = async () => {
    const size = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(size.scrollWidth).toBeLessThanOrEqual(size.clientWidth);
  };
  async function loginAs(username, password) {
    await page.locator('#loginTabBtn').click();
    await page.locator('#loginForm input[name="username"]').fill(username);
    await page.locator('#loginForm input[name="password"]').fill(password);
    // 只取第一次登录响应：退出后再登录必须首个请求即成功，不能先 403 再重试。
    const loginResponsePromise = page.waitForResponse((loginResponse) => loginResponse.url() === `${baseURL}/api/auth/login`);
    await page.locator('#loginForm button[type="submit"]').click();
    const loginResponse = await loginResponsePromise;
    expect(loginResponse.status(), await loginResponse.text()).toBe(200);
    await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
    await page.waitForFunction(
      () => window.v2State && window.v2State.authenticated && !window.v2State.loading,
      null,
      { timeout: 15_000 },
    );
  }

  // --- 1. 375px 视口下的登录层：产品名统一、label 关联、首个输入框聚焦、焦点陷阱、Esc 不关闭 ---
  await page.setViewportSize({ width: 375, height: 812 });
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  expect(response?.status()).toBe(200);
  await expect(page).toHaveTitle(/^Clash Config Gen/);
  await expect(page.locator('.logo-text')).toContainText('Clash Config Gen');
  await expect(page.locator('.logo-text')).not.toContainText('OpenClash');
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  await expect(page.locator('#loginForm').getByLabel('用户名')).toHaveAttribute('id', 'loginUsername');
  await expect(page.locator('#loginForm').getByLabel('密码', { exact: true })).toHaveAttribute('id', 'loginPassword');
  await expect(page.locator('#registerForm').getByLabel('确认密码', { exact: true })).toHaveAttribute('id', 'registerPasswordConfirm');
  await expect(page.locator('#loginUsername')).toBeFocused();
  for (let index = 0; index < 8; index += 1) {
    await page.keyboard.press(index % 3 === 2 ? 'Shift+Tab' : 'Tab');
    expect(await page.evaluate(() => Boolean(document.activeElement && document.activeElement.closest('#loginOverlay .login-card')))).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  await noHorizontalScroll();

  await loginAs(adminUsername, adminPassword);
  await expect(page.locator('#footerNodeCount')).toBeVisible();
  await expect(page.locator('#footerRuleCount')).toBeVisible();
  for (const tabId of ['#step-tab-1', '#step-tab-2', '#step-tab-3', '#step-tab-4']) {
    const tab = page.locator(tabId);
    // ≤1180px 时导航只显示数字，必须有可读的 aria-label。
    await expect(tab).toHaveAttribute('aria-label', /^步骤 \d：/);
    await tab.click();
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await noHorizontalScroll();
  }
  await expect(page.locator('#workspaceNav')).toBeVisible();

  // 用户菜单按钮的 aria-expanded 随开合更新。
  const avatar = page.locator('#userAvatar');
  await expect(avatar).toHaveAttribute('aria-haspopup', 'true');
  await expect(avatar).toHaveAttribute('aria-expanded', 'false');
  await avatar.click();
  await expect(avatar).toHaveAttribute('aria-expanded', 'true');
  await avatar.focus();
  await page.keyboard.press('Escape');
  await expect(avatar).toHaveAttribute('aria-expanded', 'false');

  // 减少动态效果：无限循环背景动画被停用。
  await page.emulateMedia({ reducedMotion: 'reduce' });
  expect(await page.evaluate(() => getComputedStyle(document.querySelector('.bg-grid')).animationName)).toBe('none');
  await page.emulateMedia({ reducedMotion: 'no-preference' });

  // --- 2. 节点表单与自动保存/排序竞态 ---
  await page.evaluate(async () => {
    window.v2State.config.proxies = [];
    window.v2State.config.custom_rules = [];
    window.v2State.config.custom_rule_providers = {};
    window.saveChain.markDirty();
    await window.saveChain.flushDraftSave();
  });
  await waitForSaved(page);
  await page.locator('#step-tab-1').click();
  const raceYaml = ['A', 'B', 'C'].map((suffix) => [
    `  - name: Race-${suffix}`,
    '    type: ss',
    `    server: ${suffix.toLowerCase()}.example.com`,
    '    port: 8388',
    '    cipher: aes-128-gcm',
    '    password: race-password',
  ].join('\n'));
  const raceImport = await importMethod(page, 'yaml', `proxies:\n${raceYaml.join('\n')}\n`);
  expect(raceImport.status(), await raceImport.text()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(3, { timeout: 15_000 });

  const nodeForm = page.locator('#nodeFormPanel');
  const cardFor = (name) => page.locator('#nodeGrid .node-card').filter({ hasText: name }).first();
  await cardFor('Race-B').getByRole('button', { name: '编辑' }).click();
  await expect(nodeForm).toBeVisible();
  // 编辑中的节点禁止排序、删除与拖拽。
  await expect(cardFor('Race-B').getByRole('button', { name: '上移', includeHidden: true })).toBeDisabled();
  await expect(cardFor('Race-B').getByRole('button', { name: '下移', includeHidden: true })).toBeDisabled();
  await expect(cardFor('Race-B').getByRole('button', { name: '删除', includeHidden: true })).toBeDisabled();
  expect(await cardFor('Race-B').getAttribute('draggable')).toBe('false');

  const serverInput = nodeForm.getByLabel('服务器地址');
  await serverInput.fill('race-b-edited.example.com');
  // 表单未保存时移动另一个节点：编辑节点索引改变，且自动保存回包触发 renderAll。
  const reorderSave = page.waitForResponse((item) => item.url() === `${baseURL}/api/config` && item.request().method() === 'PUT');
  // 模态框使背景不可交互，模拟已经排队的重排事件，继续验证异步回包。
  await cardFor('Race-C').getByRole('button', { name: '上移', includeHidden: true }).dispatchEvent('click');
  expect((await reorderSave).status()).toBe(200);
  await waitForSaved(page);
  // 回包不得重建表单，用户输入保留；锁定跟随节点到新位置。
  await expect(serverInput).toHaveValue('race-b-edited.example.com');
  await expect(cardFor('Race-B').getByRole('button', { name: '删除', includeHidden: true })).toBeDisabled();
  await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
  await expect(nodeForm).toBeHidden({ timeout: 15_000 });
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.proxies.map((node) => `${node.name}@${node.server}`))).toEqual([
    'Race-A@a.example.com',
    'Race-C@c.example.com',
    'Race-B@race-b-edited.example.com',
  ]);

  // /api/node/build 挂起期间保存回包整体替换 state.config：必须写回原节点，不能追加重复节点。
  await cardFor('Race-A').getByRole('button', { name: '编辑' }).click();
  await expect(nodeForm).toBeVisible();
  await nodeForm.getByLabel('端口').fill('9555');
  let releaseBuild;
  const buildGate = new Promise((resolve) => { releaseBuild = resolve; });
  await page.route(`${baseURL}/api/node/build`, async (route) => {
    await buildGate;
    await route.continue();
  });
  await nodeForm.getByRole('button', { name: '保存节点草稿' }).click();
  await page.evaluate(async () => {
    window.v2State.config.custom_rules = window.v2State.config.custom_rules.concat(['DOMAIN-SUFFIX,race.example.test,Proxy']);
    window.saveChain.markDirty();
    await window.saveChain.flushDraftSave();
  });
  releaseBuild();
  await expect(nodeForm).toBeHidden({ timeout: 15_000 });
  await page.unroute(`${baseURL}/api/node/build`);
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.proxies.map((node) => `${node.name}:${node.port}`))).toEqual([
    'Race-A:9555',
    'Race-C:8388',
    'Race-B:8388',
  ]);
  expect(await state(page, () => window.v2State.config.custom_rules)).toContain('DOMAIN-SUFFIX,race.example.test,Proxy');

  // --- 3. 退出登录清空上一用户的节点、订阅链接与管理员结果中的明文 Token ---
  const temporaryUsername = `e2e-logout-${Date.now()}`;
  await page.locator('#adminUsername').fill(temporaryUsername);
  await page.locator('#adminPassword').fill(temporaryUserPassword);
  await page.locator('#adminPanelHost').getByRole('button', { name: '创建用户' }).click();
  const temporaryRow = page.locator('#adminPanelHost .admin-row').filter({ hasText: temporaryUsername }).first();
  await expect(temporaryRow).toBeVisible({ timeout: 15_000 });
  await temporaryRow.getByRole('button', { name: '重置 Token' }).click();
  await expect(page.locator('#adminPanelHost .admin-result')).toContainText('Token：', { timeout: 15_000 });
  const adminResultText = await page.locator('#adminPanelHost .admin-result').textContent();
  const plainToken = String(adminResultText || '').split('Token：')[1].trim();
  expect(plainToken.length).toBeGreaterThan(8);
  const ownSubscriptionUrl = String(await page.locator('#subUrl').textContent());
  expect(ownSubscriptionUrl).toContain('/sub/');

  await avatar.click();
  await page.locator('#userDropdown').getByRole('button', { name: '退出登录' }).click();
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/, { timeout: 15_000 });
  await expect(page.locator('#loginUsername')).toBeFocused();
  // 退出后登录层不得预填上一用户的明文密码（登录表单已在登录成功时重置，showAuthOverlay 再清空一次）。
  await expect(page.locator('#loginPassword')).toHaveValue('');
  await expect(page.locator('#loginUsername')).toHaveValue('');
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(0);
  await expect(page.locator('#subUrl')).toHaveText('尚未发布订阅');
  await expect(page.locator('#adminPanelHost')).toBeHidden();
  await expect(page.locator('#adminPanelHost .admin-result')).toHaveCount(0);
  const bodyAfterLogout = await page.evaluate(() => document.body.textContent || '');
  expect(bodyAfterLogout).not.toContain(plainToken);
  expect(bodyAfterLogout).not.toContain(ownSubscriptionUrl);
  expect(bodyAfterLogout).not.toContain('Race-A');
  expect(await state(page, () => ({
    authCsrf: Boolean(window.v2State.authCsrf),
    csrfToken: window.v2State.csrfToken,
    adminResult: window.v2State.adminResult,
    proxies: window.v2State.config.proxies.length,
  }))).toEqual({ authCsrf: true, csrfToken: '', adminResult: '', proxies: 0 });

  // 退出后再登录：首个登录请求必须使用 auth 用途 token 直接成功。
  await loginAs(adminUsername, adminPassword);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(3, { timeout: 15_000 });

  // --- 4. 会话中途过期：弹出登录层，同一用户重登后可保留并保存未保存修改 ---
  await page.locator('#step-tab-3').click();
  await page.context().clearCookies();
  tracker.allowResponse(
    (responseItem, request) => request.method() === 'PUT' && responseItem.status() === 401 && responseItem.url() === `${baseURL}/api/config`,
    '会话过期后的草稿保存被拒绝',
    'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
  );
  await page.locator('#ruleType').selectOption('DOMAIN-SUFFIX');
  await page.locator('#ruleValue').fill('expired.example.test');
  await page.locator('#ruleTarget').fill('Proxy');
  await page.locator('#addRuleBtn').click();
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/, { timeout: 15_000 });
  expect(await state(page, () => window.v2State.dirtyGeneration > window.v2State.savedGeneration)).toBe(true);
  const keepDialog = new Promise((resolve) => {
    page.once('dialog', async (dialog) => {
      const message = dialog.message();
      await dialog.accept();
      resolve(message);
    });
  });
  await loginAs(adminUsername, adminPassword);
  expect(await keepDialog).toContain('登录过期前有尚未保存的修改');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toContain('DOMAIN-SUFFIX,expired.example.test,Proxy');

  tracker.assertClean();
});

test('V2 主页外置资源与 CSP（生产路径）：响应头收紧、无调试对象暴露且可正常登录使用', async ({ page }) => {
  const violations = [];
  page.on('console', (message) => {
    if (/Content Security Policy|Refused to (?:execute|load|apply)/i.test(message.text())) violations.push(message.text());
  });
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push(`${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  const response = await page.goto(`${baseURL}/`, { waitUntil: 'load' });
  expect(response?.status()).toBe(200);
  const csp = response?.headers()['content-security-policy'] || '';
  expect(csp).toContain("script-src 'self'");
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  // 生产路径不注入 __CCG_DEBUG__：内部状态与保存链不得挂到全局。
  expect(await page.evaluate(() => ({ state: typeof window.v2State, chain: typeof window.saveChain }))).toEqual({ state: 'undefined', chain: 'undefined' });
  const inline = await page.evaluate(() => ({
    scripts: Array.from(document.querySelectorAll('script:not([src])')).length,
    handlers: Array.from(document.querySelectorAll('*')).filter((el) => el.getAttributeNames().some((name) => name.startsWith('on'))).length,
  }));
  expect(inline).toEqual({ scripts: 0, handlers: 0 });
  expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);
  expect(violations).toEqual([]);

  // 生产路径下页面仍可正常登录并加载工作台。
  await page.locator('#loginForm input[name="username"]').fill(adminUsername);
  await page.locator('#loginForm input[name="password"]').fill(adminPassword);
  await page.locator('#loginForm button[type="submit"]').click();
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
  await expect(page.locator('#userAvatar')).toHaveAttribute('title', adminUsername, { timeout: 15_000 });
  await expect(page.locator('#draftStatus')).not.toHaveText('登录后加载你的独立草稿');
  await page.locator('#step-tab-2').click();
  await expect(page.locator('#step2')).toBeVisible();
  expect(await page.evaluate(() => typeof window.v2State)).toBe('undefined');
  expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);
});

// 换号与迟到回包回归共用的辅助：以管理员身份创建一个普通用户。
async function createPlainUser(page, username, password) {
  const status = await page.evaluate(async ({ name, secret }) => {
    const response = await fetch(`/api/users/${encodeURIComponent(name)}`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': window.v2State.csrfToken },
      body: JSON.stringify({ password: secret, is_admin: false }),
    });
    return response.status;
  }, { name: username, secret: password });
  expect(status).toBe(200);
}

async function signInViaForm(page, username, password) {
  await page.locator('#loginTabBtn').click();
  await page.locator('#loginForm input[name="username"]').fill(username);
  await page.locator('#loginForm input[name="password"]').fill(password);
  await page.locator('#loginForm button[type="submit"]').click();
  await expect(page.locator('#loginOverlay')).not.toHaveClass(/active/, { timeout: 15_000 });
  await page.waitForFunction(
    () => window.v2State && window.v2State.authenticated && !window.v2State.loading,
    null,
    { timeout: 15_000 },
  );
}

test('V2 历史草稿损坏时只在用户确认后覆盖，取消和单独校验都不写入', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const username = `restore-${Date.now()}`;
  await createPlainUser(page, username, temporaryUserPassword);
  await page.locator('#userAvatar').click();
  await page.locator('#userDropdown').getByRole('button', { name: /退出/ }).click();
  const writes = [];
  let validates = 0;
  await page.route('**/api/config', async (route) => {
    if (route.request().method() === 'PUT') {
      writes.push(route.request().postDataJSON().confirm_replace_corrupt_draft);
      await route.continue();
      return;
    }
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), draft_corrupted: true } });
  });
  page.on('request', (request) => {
    if (request.url().endsWith('/api/validate')) validates += 1;
  });
  await signInViaForm(page, username, temporaryUserPassword);
  await expect(page.locator('#draftStatus')).toContainText('原数据已保留');
  await page.locator('#step-tab-4').click();
  await page.locator('#validateBtn').click();
  await expect(page.locator('.toast').last()).toContainText('校验会保存草稿');
  expect(validates).toBe(0);
  await page.locator('#step-tab-3').click();
  const select = page.locator('#ruleSource');
  page.once('dialog', (dialog) => dialog.dismiss());
  await select.selectOption('none');
  await expect(select).toHaveValue('dustinwin规则');
  expect(writes).toEqual([]);
  page.once('dialog', (dialog) => dialog.accept());
  await select.selectOption('none');
  await waitForSaved(page);
  await select.selectOption('dustinwin规则');
  await waitForSaved(page);
  expect(writes).toEqual([true, undefined]);
});

test('V2 换号回归：会话过期后用另一账号登录应清空节点、订阅链接与 YAML 区', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const otherUser = `e2e-swap-${Date.now()}`;
  await createPlainUser(page, otherUser, temporaryUserPassword);

  await page.locator('#step-tab-1').click();
  const imported = await importMethod(page, 'yaml', 'proxies:\n  - name: Swap-A\n    type: ss\n    server: swap-a.example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: swap-password\n');
  expect(imported.status(), await imported.text()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-4').click();
  await page.locator('#validateBtn').click();
  await expect(page.locator('#yamlWrap')).toHaveClass(/show/, { timeout: 30_000 });
  await expect(page.locator('#yamlCode')).toContainText('Swap-A');
  const adminSubscriptionUrl = String(await page.locator('#subUrl').textContent());
  expect(adminSubscriptionUrl).toContain('/sub/');

  // 会话过期：清 Cookie 后触发一次写入，弹出登录层。
  await page.context().clearCookies();
  await page.locator('#step-tab-3').click();
  await page.locator('#ruleType').selectOption('DOMAIN-SUFFIX');
  await page.locator('#ruleValue').fill('swap.example.test');
  await page.locator('#ruleTarget').fill('Swap-Policy-A');
  await page.locator('#addRuleBtn').click();
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/, { timeout: 15_000 });
  await expect(page.locator('#loginPassword')).toHaveValue('');

  // 换另一账号登录：上一用户的节点、订阅链接、YAML 与规则输入框都不得残留。
  await signInViaForm(page, otherUser, temporaryUserPassword);
  await expect(page.locator('#nodeGrid .node-card')).toHaveCount(0, { timeout: 15_000 });
  await expect(page.locator('#yamlCode')).not.toContainText('Swap-A');
  await expect(page.locator('#yamlWrap')).not.toHaveClass(/show/);
  expect(String(await page.locator('#subUrl').textContent())).not.toBe(adminSubscriptionUrl);
  await expect(page.locator('#ruleValue')).toHaveValue('');
  // 目标策略框被清空后 renderRules 会回填默认策略，只要不是上一用户填写的值即可。
  await expect(page.locator('#ruleTarget')).not.toHaveValue('Swap-Policy-A');
  const snapshot = await page.evaluate(() => ({
    username: window.v2State.user && window.v2State.user.username,
    proxies: window.v2State.config.proxies.length,
    rules: window.v2State.config.custom_rules,
    body: document.body.textContent || '',
  }));
  expect(snapshot.username).toBe(otherUser);
  expect(snapshot.proxies).toBe(0);
  expect(snapshot.rules.join('\n')).not.toContain('swap.example.test');
  expect(snapshot.body).not.toContain('Swap-A');
  expect(snapshot.body).not.toContain(adminSubscriptionUrl);
});

test('V2 迟到回包回归：/api/validate 挂起期间退出并换号登录，放行后不得写回上一用户 YAML', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const otherUser = `e2e-late-${Date.now()}`;
  await createPlainUser(page, otherUser, temporaryUserPassword);

  await page.locator('#step-tab-1').click();
  const imported = await importMethod(page, 'yaml', 'proxies:\n  - name: Late-A\n    type: ss\n    server: late-a.example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: late-password\n');
  expect(imported.status(), await imported.text()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-4').click();

  // 在发出请求时立即用 A 的会话取回真实回包，再挂起到换号之后才交给页面。
  let releaseValidate;
  const validateGate = new Promise((resolve) => { releaseValidate = resolve; });
  let heldBody = '';
  let validateHeld;
  const validateIntercepted = new Promise((resolve) => { validateHeld = resolve; });
  await page.route(`${baseURL}/api/validate`, async (route) => {
    const upstream = await route.fetch();
    heldBody = await upstream.text();
    validateHeld();
    await validateGate;
    await route.fulfill({ response: upstream, body: heldBody });
  });
  await page.locator('#validateBtn').click();
  await validateIntercepted;
  expect(heldBody).toContain('Late-A');

  await page.locator('#userAvatar').click();
  await page.locator('#userDropdown').getByRole('button', { name: '退出登录' }).click();
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/, { timeout: 15_000 });
  await expect(page.locator('#loginPassword')).toHaveValue('');
  await signInViaForm(page, otherUser, temporaryUserPassword);
  // 让新用户草稿代数与 A 发起校验时一致（均为 1），旧回包若未被丢弃就会通过代数比对并写入页面。
  await page.locator('#step-tab-1').click();
  const lateImport = await importMethod(page, 'yaml', 'proxies:\n  - name: Late-B\n    type: ss\n    server: late-b.example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: late-b-password\n');
  expect(lateImport.status(), await lateImport.text()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-4').click();

  releaseValidate();
  await page.waitForTimeout(800);
  await page.unroute(`${baseURL}/api/validate`);
  await expect(page.locator('#yamlCode')).not.toContainText('Late-A');
  await expect(page.locator('#yamlWrap')).not.toHaveClass(/show/);
  expect(await page.evaluate(() => ({
    validation: window.v2State.validation,
    proxies: window.v2State.config.proxies.map((node) => node.name),
    validateInFlight: window.v2State.validateInFlight,
  }))).toEqual({ validation: null, proxies: ['Late-B'], validateInFlight: false });
  await expect(page.locator('#validateBtn')).toBeEnabled();
});

test('V2 渲染性能回归：保存回包复用卡片、筛选只隐藏、全局设置跨组可见性与焦点保留、目标下拉懒填充', async ({ page }) => {
  test.setTimeout(180_000);
  const tracker = trackPageFailures(page);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);

  // serial 模式下前面用例共用 admin 草稿；先经产品保存链清空节点与规则。
  await page.evaluate(async () => {
    window.v2State.config.proxies = [];
    window.v2State.config.custom_rules = [];
    window.v2State.config.custom_rule_providers = {};
    window.saveChain.markDirty();
    await window.saveChain.flushDraftSave();
  });
  await waitForSaved(page);

  await page.locator('#step-tab-1').click();
  const perfYaml = ['A', 'B', 'C', 'D'].map((suffix) => [
    `  - name: Perf-${suffix}`,
    '    type: ss',
    `    server: perf-${suffix.toLowerCase()}.example.com`,
    '    port: 8388',
    '    cipher: aes-128-gcm',
    '    password: perf-password',
  ].join('\n'));
  const perfImport = await importMethod(page, 'yaml', `proxies:\n${perfYaml.join('\n')}\n`);
  expect(perfImport.status(), await perfImport.text()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();
  const cards = page.locator('#nodeGrid .node-card');
  await expect(cards).toHaveCount(4, { timeout: 15_000 });

  // --- 1. 保存回包不重建节点卡片：同一元素引用保留，且不再重放 popIn 入场动画 ---
  // 等首次出现的入场动画（含 400ms 兜底）结束。
  await expect.poll(() => page.evaluate(() => document.querySelectorAll('#nodeGrid .node-card.is-entering').length), { timeout: 5_000 }).toBe(0);
  await page.evaluate(() => {
    document.querySelectorAll('#nodeGrid .node-card').forEach((card) => { card.__perfMark = card.textContent.match(/Perf-[A-D]/)[0]; });
  });
  const afterSave = await page.evaluate(async () => {
    window.v2State.config.custom_rules = window.v2State.config.custom_rules.concat(['DOMAIN-SUFFIX,perf.example.test,Proxy']);
    window.saveChain.markDirty();
    await window.saveChain.flushDraftSave();
    const nodeCards = Array.from(document.querySelectorAll('#nodeGrid .node-card'));
    return {
      marks: nodeCards.map((card) => card.__perfMark || null),
      entering: nodeCards.filter((card) => card.classList.contains('is-entering')).length,
      popIn: document.getAnimations().filter((animation) => animation.animationName === 'popIn'
        && animation.effect && animation.effect.target && animation.effect.target.closest
        && animation.effect.target.closest('#nodeGrid')).length,
    };
  });
  expect(afterSave).toEqual({ marks: ['Perf-A', 'Perf-B', 'Perf-C', 'Perf-D'], entering: 0, popIn: 0 });
  await waitForSaved(page);

  // 排序只移动对应卡片，元素引用不变，也不触发入场动画。
  await page.locator('#nodeGrid .node-card').filter({ hasText: 'Perf-C' }).getByRole('button', { name: '上移' }).click();
  await waitForSaved(page);
  expect(await page.evaluate(() => Array.from(document.querySelectorAll('#nodeGrid .node-card')).map((card) => ({
    mark: card.__perfMark || null,
    index: card.dataset.index,
    entering: card.classList.contains('is-entering'),
  })))).toEqual([
    { mark: 'Perf-A', index: '0', entering: false },
    { mark: 'Perf-C', index: '1', entering: false },
    { mark: 'Perf-B', index: '2', entering: false },
    { mark: 'Perf-D', index: '3', entering: false },
  ]);
  expect(await state(page, () => window.v2State.config.proxies.map((node) => node.name))).toEqual(['Perf-A', 'Perf-C', 'Perf-B', 'Perf-D']);

  // --- 2. 搜索只隐藏不匹配卡片，匹配卡片元素引用不变 ---
  await page.locator('#nodeSearch').fill('perf-b');
  await expect(page.locator('#nodeGrid .node-card:not([data-hidden="true"])')).toHaveCount(1, { timeout: 5_000 });
  await expect(cards).toHaveCount(4);
  expect(await page.evaluate(() => Array.from(document.querySelectorAll('#nodeGrid .node-card')).map((card) => ({
    mark: card.__perfMark || null,
    hidden: card.dataset.hidden === 'true',
  })))).toEqual([
    { mark: 'Perf-A', hidden: true },
    { mark: 'Perf-C', hidden: true },
    { mark: 'Perf-B', hidden: false },
    { mark: 'Perf-D', hidden: true },
  ]);
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Perf-B' })).toBeVisible();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'Perf-A' })).toBeHidden();
  await page.locator('#nodeSearch').fill('');
  await expect(page.locator('#nodeGrid .node-card:not([data-hidden="true"])')).toHaveCount(4, { timeout: 5_000 });
  expect(await page.evaluate(() => Array.from(document.querySelectorAll('#nodeGrid .node-card')).map((card) => card.__perfMark || null))).toEqual(['Perf-A', 'Perf-C', 'Perf-B', 'Perf-D']);

  // --- 3. 全局设置：非“基础”组字段输入不会误隐藏依赖 is_desktop / enable_core_options 的字段 ---
  await page.locator('#step-tab-3').click();
  await expect(page.locator('#modeDesktopBtn')).toBeEnabled({ timeout: 5_000 });
  await page.locator('#modeDesktopBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.is_desktop)).toBe(true);
  const panel = page.locator('#globalSchemaPanel');
  const speedGroup = panel.locator('details[data-group="speed"]');
  const dnsGroup = panel.locator('details[data-group="dns"]');
  if (!(await speedGroup.evaluate((details) => details.open))) await speedGroup.locator('summary').click();
  // 手动收起默认展开的 DNS 分组，保存回包后应保持收起。
  if (await dnsGroup.evaluate((details) => details.open)) await dnsGroup.locator('summary').click();
  const visibilityMap = () => page.evaluate(() => Object.fromEntries(
    Array.from(document.querySelectorAll('#globalSchemaPanel [data-field-key]')).map((control) => [
      control.dataset.fieldKey,
      !control.closest('.schema-field').classList.contains('schema-field-hidden'),
    ]),
  ));
  const beforeVisibility = await visibilityMap();
  expect(beforeVisibility.find_process_mode).toBe(true);
  const tolerance = panel.locator('[data-field-key="url_test_tolerance"]');
  await tolerance.click();
  await page.keyboard.type('7');
  expect(await visibilityMap()).toEqual(beforeVisibility);
  await expect(panel.locator('[data-field-key="find_process_mode"]')).toBeVisible();

  // A 字段 change 后立即聚焦 B 输入：保存回包不得覆盖 B 的未提交输入、不得抢走焦点或改变分组展开状态。
  // 50 曾被旧默认值迁移逻辑强制改回 30，应保留用户实际输入。
  await tolerance.fill('50');
  const testUrl = panel.locator('[data-field-key="url_test_url"]');
  const originalTestUrl = await testUrl.inputValue();
  const toleranceSave = page.waitForResponse((item) => item.url() === `${baseURL}/api/config` && item.request().method() === 'PUT');
  await testUrl.click();
  // macOS 下 End 键不移动光标，直接把光标放到末尾再输入。
  await testUrl.evaluate((input) => input.setSelectionRange(input.value.length, input.value.length));
  await page.keyboard.type('?perf=1');
  expect((await toleranceSave).status()).toBe(200);
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.url_test_tolerance)).toBe(50);
  await expect(testUrl).toBeFocused();
  await expect(testUrl).toHaveValue(`${originalTestUrl}?perf=1`);
  expect(await state(page, () => window.v2State.config.global_config.url_test_url)).toBe(originalTestUrl);
  expect(await speedGroup.evaluate((details) => details.open)).toBe(true);
  expect(await dnsGroup.evaluate((details) => details.open)).toBe(false);
  await testUrl.fill(originalTestUrl);
  await testUrl.press('Tab');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.url_test_url)).toBe(originalTestUrl);

  // --- 4. 旧草稿里已有的目标覆盖：预览按实际目标显示并提示，可一键恢复 ---
  await page.locator('#ruleSource').selectOption('dustinwin规则');
  await waitForSaved(page);
  const providerTargets = page.locator('#providerTargetsPanel');
  await expect(providerTargets.getByRole('button', { name: '恢复当前规则源默认目标' })).toHaveCount(0);
  await page.evaluate(() => { window.v2State.config.global_config.dustinwin_provider_targets = { ai: 'Perf-B', cnip: 'DIRECT' }; });
  await tolerance.fill('56');
  await tolerance.press('Tab');
  await waitForSaved(page);
  // 真实场景是加载旧草稿，刷新后由服务端数据渲染。
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.v2State && window.v2State.authenticated && !window.v2State.loading);
  await page.locator('#step-tab-3').click();
  await expect(providerTargets.locator('.target-row').filter({ hasText: 'AI 服务' }).locator('.rule-target')).toHaveText('→ Perf-B');
  await expect(providerTargets.locator('.flow-override-note')).toContainText('2 条');
  await providerTargets.getByRole('button', { name: '恢复当前规则源默认目标' }).click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.global_config.dustinwin_provider_targets)).toEqual({});
  await expect(providerTargets.locator('.flow-override-note')).toHaveCount(0);

  tracker.assertClean();
});

test('V2 onekey 导入回归：标记默认勾选覆盖、就地更新，XHTTP 字段经表单往返不丢', async ({ page }) => {
  test.setTimeout(120_000);
  const tracker = trackPageFailures(page);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const exportYaml = (server, password) => `# onekey-export schema=1 core=v1.19.33
proxies:
  - name: "OneKeyE2E-ss"
    type: ss
    server: "${server}"
    port: 9529
    cipher: 2022-blake3-aes-128-gcm
    password: "${password}"
    udp: true
  - name: "OneKeyE2E-vless-xhttp"
    type: vless
    server: "${server}"
    port: 9531
    uuid: 123e4567-e89b-12d3-a456-426614174000
    network: xhttp
    tls: true
    udp: true
    alpn:
      - h2
    servername: www.apple.com
    client-fingerprint: chrome
    encryption: "mlkem768x25519plus.native.0rtt.fixture"
    reality-opts:
      public-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA
      short-id: "1234abcd"
    xhttp-opts:
      path: /fixture
      mode: stream-one
`;
  const nodeByName = (name) => page.evaluate((target) => {
    const list = window.v2State.config.proxies;
    const index = list.findIndex((node) => node.name === target);
    return { index, node: list[index], total: list.length, sources: (window.v2State.config.import_sources || []).length };
  }, name);
  await page.locator('#step-tab-1').click();
  await page.locator('.method-card[data-method="yaml"]').click();
  const input = page.locator('#importInput');
  const replace = page.locator('#importReplace');

  // 带标记的内容默认勾选，首次导入全部新增
  await input.fill(exportYaml('203.0.113.7', 'old-password'));
  await expect(replace).toBeChecked();
  await page.locator('#importBtn').click();
  await expect(page.locator('#importSummary')).toContainText('本次导入 2 个节点；覆盖 0 个', { timeout: 15_000 });
  await waitForSaved(page);
  await expect(replace).not.toBeChecked();
  const before = await nodeByName('OneKeyE2E-ss');
  expect(before.node.server).toBe('203.0.113.7');

  // 重新导入就地更新，顺序不变，旧来源被清掉，不留空来源
  await input.fill(exportYaml('203.0.113.8', 'new-password'));
  await expect(replace).toBeChecked();
  await page.locator('#importBtn').click();
  await expect(page.locator('#importSummary')).toContainText('本次导入 0 个节点；覆盖 2 个', { timeout: 15_000 });
  await waitForSaved(page);
  const after = await nodeByName('OneKeyE2E-ss');
  expect(after.index).toBe(before.index);
  expect(after.total).toBe(before.total);
  expect(after.sources).toBe(before.sources);
  expect(after.node.server).toBe('203.0.113.8');
  expect(after.node.password).toBe('new-password');

  // 没有标记时保持原有行为：重名跳过
  const beforeSkip = await state(page, () => window.v2State.dirtyGeneration);
  await input.fill(exportYaml('203.0.113.9', 'ignored').replace('# onekey-export schema=1 core=v1.19.33\n', ''));
  await expect(replace).not.toBeChecked();
  await page.locator('#importBtn').click();
  await expect(page.locator('#importSummary')).toContainText('跳过 2 个', { timeout: 15_000 });
  expect(await nodeByName('OneKeyE2E-ss')).toEqual(after);
  expect(await state(page, () => window.v2State.dirtyGeneration)).toBe(beforeSkip);
  await expect(input).toHaveValue(/203\.0\.113\.9/);

  // Reality 字段和 XHTTP 字段都要出现，保存后节点不丢内容；无 flow 的节点也一样
  await page.locator('#step-tab-2').click();
  const card = page.locator('#nodeGrid .node-card').filter({ hasText: 'OneKeyE2E-vless-xhttp' }).first();
  // 鼠标停在卡片下边缘时，悬停效果不能移走卡片并反复触发进出。
  await card.scrollIntoViewIfNeeded();
  await card.evaluate(el => Promise.all(el.getAnimations().map(a => a.finished.catch(() => {}))));
  const bounds = await card.boundingBox();
  await page.mouse.move(bounds.x + bounds.width / 2, bounds.y + bounds.height - 2);
  await expect(card).toHaveCSS('transform', 'none');
  await card.getByRole('button', { name: '编辑' }).click();
  const form = page.locator('#nodeFormPanel');
  await expect(form).toBeVisible();
  await expect(form.locator('[data-field-key="vless_xhttp_path"]')).toHaveValue('/fixture');
  await expect(form.locator('[data-field-key="vless_xhttp_mode"]')).toHaveValue('stream-one');
  await expect(form.locator('[data-field-key="vless_encryption"]')).toHaveValue('mlkem768x25519plus.native.0rtt.fixture');
  await expect(form.locator('[data-field-key="vless_public_key"]')).toBeVisible();
  await expect(form.locator('[data-field-key="vless_short_id"]')).toHaveValue('1234abcd');
  await form.getByRole('button', { name: '保存节点草稿' }).click();
  await expect(page.locator('#nodeGrid .node-card').filter({ hasText: 'OneKeyE2E-vless-xhttp' })).toHaveCount(1);
  await waitForSaved(page);
  const saved = (await nodeByName('OneKeyE2E-vless-xhttp')).node;
  expect(saved['xhttp-opts']).toEqual({ path: '/fixture', mode: 'stream-one' });
  const preset = form.locator('[data-field-key="vless_xhttp_window"]');
  const bytes = form.locator('[data-field-key="vless_xhttp_window_bytes"]');
  const key = 'max-receive-buffer-per-stream';
  for (const [previous, selection, expected] of [
    ['default', '16777216', 16777216], ['16777216', 'custom', 12345678],
    ['custom', 'custom', 0], ['custom', 'default', undefined]
  ]) {
    await card.getByRole('button', { name: '编辑' }).click();
    await expect(preset).toHaveValue(previous);
    if (previous === 'custom') await expect(bytes).toHaveValue(expected === 0 ? '12345678' : '0');
    await preset.selectOption(selection);
    if (selection === 'custom') await bytes.fill(String(expected));
    else await expect(bytes).toBeHidden();
    await form.getByRole('button', { name: '保存节点草稿' }).click();
    await expect(form).toBeHidden();
    await waitForSaved(page);
    const edited = (await nodeByName('OneKeyE2E-vless-xhttp')).node;
    expect(edited['xhttp-opts'][key]).toBe(expected);
    expect(edited['xhttp-opts'].path).toBe('/fixture');
  }
  expect(saved.encryption).toBe('mlkem768x25519plus.native.0rtt.fixture');
  expect(saved.alpn).toEqual(['h2']);
  expect(saved['reality-opts']['short-id']).toBe('1234abcd');
  expect(saved.flow).toBeUndefined();
  tracker.assertClean();
});

test('V2 onekey 表单回显：smux Brutal 与 TFO 勾选，Hy2 不写入默认带宽，取消 smux 生效', async ({ page }) => {
  test.setTimeout(120_000);
  const tracker = trackPageFailures(page);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  await page.locator('#step-tab-1').click();
  await page.locator('.method-card[data-method="yaml"]').click();
  await page.locator('#importInput').fill(`- name: "Echo-Vision"
  type: vless
  server: 203.0.113.7
  port: 9527
  uuid: 123e4567-e89b-12d3-a456-426614174000
  network: tcp
  tls: true
  udp: true
  tfo: true
  flow: xtls-rprx-vision
  servername: www.apple.com
  reality-opts:
    public-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA
    short-id: "1234abcd"
  client-fingerprint: chrome
  smux:
    enabled: true
    protocol: smux
    max-connections: 4
    min-streams: 4
    padding: true
    brutal-opts:
      enabled: true
      up: 900
      down: 800
- name: "Echo-TrustTunnel"
  type: trusttunnel
  server: 203.0.113.7
  port: 9532
  username: onekey
  password: test-endpoint
  sni: example.com
  fingerprint: "${'AB'.repeat(32)}"
  skip-cert-verify: false
  udp: true
  quic: true
  alpn: [h3]
  congestion-controller: bbr
  bbr-profile: standard
  health-check: true
- name: "Echo-Hy2"
  type: hysteria2
  server: 203.0.113.7
  port: 29949
  password: secret
  sni: www.bing.com
`);
  await page.locator('#importBtn').click();
  await expect(page.locator('#importSummary')).toContainText('本次导入 3 个节点', { timeout: 15_000 });
  await expect(page.locator('#importMessages')).toBeHidden();
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();
  const field = (key) => page.locator(`#nodeSchemaFields [data-field-key="${key}"]`);
  const openCard = async (name) => {
    await page.locator('#nodeGrid .node-card').filter({ hasText: name }).first().getByRole('button', { name: '编辑' }).click();
    await expect(page.locator('#nodeFormPanel')).toBeVisible();
  };
  const node = (name) => page.evaluate((target) => window.v2State.config.proxies.find((item) => item.name === target), name);
  const saveForm = async () => {
    await page.locator('#saveNodeBtn').click();
    await expect(page.locator('#nodeFormPanel')).toBeHidden({ timeout: 15_000 });
    await waitForSaved(page);
  };

  await openCard('Echo-TrustTunnel');
  await expect(field('trusttunnel_pin')).toHaveValue('AB'.repeat(32));
  await expect(field('trusttunnel_quic')).toBeChecked();
  await field('trusttunnel_quic').uncheck();
  await expect(field('trusttunnel_alpn')).toHaveValue('h2');
  await saveForm();
  const tt = await node('Echo-TrustTunnel');
  expect(tt.fingerprint).toBe('AB'.repeat(32));
  expect(tt.quic).toBeUndefined();
  expect(tt['congestion-controller']).toBeUndefined();
  expect(tt.alpn).toEqual(['h2']);

  await openCard('Echo-Vision');
  await expect(field('vless_tfo')).toBeChecked();
  await expect(field('enable_smux')).toBeChecked();
  await expect(field('smux_brutal_enabled')).toBeChecked();
  await expect(field('smux_protocol')).toHaveValue('smux');
  await expect(field('smux_brutal_up')).toHaveValue('900');
  await expect(field('smux_brutal_down')).toHaveValue('800');
  await saveForm();
  const saved = await node('Echo-Vision');
  expect(saved.smux['brutal-opts'].enabled).toBe(true);
  expect(saved.smux['min-streams']).toBe(4);
  expect(saved.tfo).toBe(true);

  await openCard('Echo-Hy2');
  await saveForm();
  const hy2 = await node('Echo-Hy2');
  expect(hy2.up).toBeUndefined();
  expect(hy2.down).toBeUndefined();

  await openCard('Echo-Vision');
  await field('enable_smux').uncheck();
  await saveForm();
  expect((await node('Echo-Vision')).smux).toBeUndefined();
  tracker.assertClean();
});

test('V2 登录错误提示：显示在登录层之上且使用错误样式', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await page.locator('#loginForm [name=username]').fill(`e2e-missing-${Date.now()}`);
  await page.locator('#loginForm [name=password]').fill(temporaryUserPassword);
  await page.locator('#loginForm button[type=submit]').click();

  const toast = page.locator('#toastWrap .toast').last();
  await expect(toast).toContainText('用户名或密码错误');
  await expect(toast).toHaveClass(/\berror\b/);
  await expect(page.locator('#loginOverlay')).toHaveClass(/active/);
  // 等入场动画结束后取提示中心点，最上层元素必须是提示本身。
  await page.waitForTimeout(400);
  const onTop = await toast.evaluate((element) => {
    const box = element.getBoundingClientRect();
    const top = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
    return Boolean(top) && element.contains(top);
  });
  expect(onTop).toBe(true);
});

test('V2 密码显示按钮与 BDP 计算器：切换明文不改值，BDP 输入有标签并能填入窗口', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });

  // 登录层密码框：切换显示后值不变，登录成功后表单重置回隐藏。
  const loginPassword = page.locator('#loginPassword');
  const loginToggle = page.locator('#loginForm .pw-toggle');
  await loginPassword.fill('Secret-123');
  await expect(loginToggle).toHaveAttribute('aria-label', '显示密码');
  await loginToggle.click();
  await expect(loginPassword).toHaveAttribute('type', 'text');
  await expect(loginToggle).toHaveAttribute('aria-pressed', 'true');
  await expect(loginPassword).toHaveValue('Secret-123');
  await loginToggle.click();
  await expect(loginPassword).toHaveAttribute('type', 'password');
  await expect(page.locator('#registerForm .pw-toggle')).toHaveCount(2);
  await loginToggle.click();
  await signInViaForm(page, adminUsername, adminPassword);
  await expect(loginPassword).toHaveAttribute('type', 'password');
  await expect(loginPassword).toHaveValue('');

  await page.locator('#step-tab-2').click();
  await page.locator('#addNodeBtn').click();
  await page.locator('#nodeProtocolSelect').selectOption('hysteria2');
  await expect(page.locator('#nodeFormPanel')).toBeVisible();
  const field = (key) => page.locator(`#nodeSchemaFields [data-field-key="${key}"]`);

  // 节点表单的 schema 密码字段同样带按钮。
  await field('node_password').fill('node-secret');
  const nodeToggle = page.locator('#nodeSchemaFields .pw-wrap:has([data-field-key="node_password"]) .pw-toggle');
  await nodeToggle.click();
  await expect(field('node_password')).toHaveAttribute('type', 'text');
  await expect(field('node_password')).toHaveValue('node-secret');

  const tool = page.locator('#quicBdpTool');
  await expect(tool.getByText('带宽（Mbps）')).toBeVisible();
  await expect(tool.getByText('延迟 RTT（ms）')).toBeVisible();
  await expect(page.locator('#quicBdpBandwidth')).toHaveValue('1000');
  await expect(page.locator('#quicBdpRtt')).toHaveValue('50');
  await expect(tool).toContainText('只参与计算，不会写入配置');
  await expect(tool).toContainText('优点');
  await expect(tool).toContainText('缺点');
  await page.locator('#quicBdpBandwidth').fill('500');
  await page.locator('#quicBdpRtt').fill('200');
  await tool.getByRole('button', { name: '计算并填入' }).click();
  expect(await field('enable_quic_params').isChecked()).toBe(true);
  // 500 Mbps × 200 ms × 125 = 12,500,000 字节。
  await expect(field('initial_stream_receive_window')).toHaveValue('12500000');
  await expect(field('max_connection_receive_window')).toHaveValue('50000000');
  await page.locator('#cancelNodeBtn').click();
});

test('V2 自定义规则表单：IP 规则默认 no-resolve，规则集默认优先且不能与内置重名', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  await page.locator('#step-tab-3').click();

  const noResolve = page.locator('#ruleNoResolve');
  await page.locator('#ruleType').selectOption('IP-CIDR');
  await expect(noResolve).toBeChecked();
  await noResolve.uncheck();
  await page.locator('#ruleType').selectOption('IP-CIDR6');
  await expect(noResolve).toBeChecked();
  await page.locator('#ruleType').selectOption('DOMAIN-SUFFIX');
  await expect(page.locator('#ruleNoResolveWrap')).toBeHidden();

  await expect(page.locator('#rulesetOrder')).toHaveValue('优先 (覆盖)');
  await page.locator('#rulesetAlias').fill('cn');
  await page.locator('#rulesetUrl').fill('https://example.com/list.yaml');
  await page.locator('#rulesetSaveBtn').click();
  await expect(page.locator('#toastWrap .toast').last()).toContainText('与内置规则集重名');
  expect(await state(page, () => Object.keys(window.v2State.config.custom_rule_providers))).not.toContain('cn');
});

test('V2 全局设置不再包含双协议回落（已移到节点页）', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  await page.locator('#step-tab-3').click();
  await expect(page.locator('#globalSchemaPanel details[data-group="speed"]')).toHaveCount(1);
  await expect(page.locator('#globalSchemaPanel details[data-group="fallback"]')).toHaveCount(0);
  await expect(page.locator('#globalSchemaPanel [data-field-key="dual_protocol_fallback"]')).toHaveCount(0);
  await expect(page.locator('#globalSchemaPanel [data-field-key="dual_protocol_priority"]')).toHaveCount(0);
});

test('V2 节点改名同步链式代理：上游改名后下游 dialer-proxy 跟着改', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  await page.locator('#step-tab-2').click();
  const field = (key) => page.locator(`#nodeSchemaFields [data-field-key="${key}"]`);
  const card = (name) => page.locator('#nodeGrid .node-card').filter({ has: page.getByText(name, { exact: true }) });
  async function addTrojan(name, dialer) {
    await page.locator('#addNodeBtn').click();
    await page.locator('#nodeProtocolSelect').selectOption('trojan');
    await expect(page.locator('#nodeFormPanel')).toBeVisible();
    await field('node_name').fill(name);
    await field('node_server').fill(`${name.toLowerCase()}.example.com`);
    await field('node_password').fill('chain-password');
    if (dialer) {
      await field('use_dialer_proxy').check();
      await field('dialer_proxy_name').fill(dialer);
    }
    await page.locator('#saveNodeBtn').click();
    await expect(card(name)).toHaveCount(1, { timeout: 15_000 });
  }
  await addTrojan('Relink-Up');
  await addTrojan('Relink-Down', 'Relink-Up');
  await waitForSaved(page);

  await card('Relink-Up').getByRole('button', { name: '编辑' }).click();
  await field('node_name').fill('Relink-Up-New');
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('.toast').last()).toContainText('1 个节点的链式代理已同步');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.proxies.find((node) => node.name === 'Relink-Down')['dialer-proxy'])).toBe('Relink-Up-New');

  // 编辑已有链式代理节点：开关与上游必须回显；取消勾选后保存应删除 dialer-proxy。
  await card('Relink-Down').getByRole('button', { name: '编辑' }).click();
  await expect(field('use_dialer_proxy')).toBeChecked();
  await expect(field('dialer_proxy_name')).toHaveValue('Relink-Up-New');
  await field('use_dialer_proxy').uncheck();
  await page.locator('#saveNodeBtn').click();
  await expect(page.locator('#nodeFormPanel')).toBeHidden({ timeout: 15_000 });
  await waitForSaved(page);
  expect(await state(page, () => 'dialer-proxy' in window.v2State.config.proxies.find((node) => node.name === 'Relink-Down'))).toBe(false);

  // 清理，避免影响共用管理员账号的其他用例。
  for (const name of ['Relink-Down', 'Relink-Up-New']) {
    page.once('dialog', (dialog) => dialog.accept());
    await card(name).getByRole('button', { name: '删除' }).click();
    await expect(card(name)).toHaveCount(0);
  }
  await waitForSaved(page);
});

test('V2 订阅二维码编码器：各容量版本输出稳定，超长内容报错', async ({ page }) => {
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  const result = await page.evaluate(async () => {
    const digest = async (value) => {
      const bytes = new TextEncoder().encode(value);
      const hash = await crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(hash).slice(0, 8)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
    };
    const samples = {};
    for (const length of [10, 72, 130, 412]) {
      const qr = window.ClashQr.encode('https://example.com/'.repeat(21).slice(0, length));
      samples[length] = [qr.version, await digest(qr.modules.map((row) => row.map((dark) => (dark ? '1' : '0')).join('')).join('\n'))];
    }
    let tooLong = '';
    try { window.ClashQr.encode('x'.repeat(413)); } catch (error) { tooLong = error.message; }
    return { samples, tooLong };
  });
  expect(result.samples).toEqual({"10":[1,"2df0f0e9f3de8c80"],"72":[5,"729e6a851c19581e"],"130":[8,"d89aa48a3b409c21"],"412":[15,"77aeb9c1e629c047"]});
  expect(result.tooLong).toContain('内容过长');
});

test('V2 分流规则回归：列表顺序与生成 YAML 一致，兜底固定最后，模式切换隐藏无效设置', async ({ page }) => {
  test.setTimeout(120_000);
  const tracker = trackPageFailures(page);
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const username = `flow-${Date.now()}`;
  await createPlainUser(page, username, temporaryUserPassword);
  await page.locator('#userAvatar').click();
  await page.locator('#userDropdown').getByRole('button', { name: /退出/ }).click();
  await signInViaForm(page, username, temporaryUserPassword);
  const imported = await importMethod(page, 'yaml', 'proxies:\n  - name: Flow-Node\n    type: ss\n    server: flow.example.com\n    port: 443\n    cipher: aes-128-gcm\n    password: flow-secret\n');
  expect(imported.status(), await imported.text()).toBe(200);
  await waitForSaved(page);

  // Hero 已移除，标语带渐变进入顶栏。
  await expect(page.locator('.hero')).toHaveCount(0);
  await expect(page.locator('.topbar .topbar-slogan .grad')).toHaveText('一套流程直接闭环');

  // 标签页图标可加载，且不被 CSP 拦截（tracker 会捕获控制台错误）。
  const iconLinks = await page.locator('link[rel="icon"]').evaluateAll((links) => links.map((link) => link.href));
  expect(iconLinks).toHaveLength(2);
  for (const href of iconLinks) {
    const icon = await page.evaluate(async (url) => {
      const image = new Image();
      image.src = url;
      await image.decode();
      return image.naturalWidth;
    }, href);
    expect(icon).toBeGreaterThan(0);
  }

  // 订阅入口在顶栏；普通用户没有侧栏，主内容占满整行。
  await expect(page.locator('.settings-panel')).toBeHidden();
  await expect(page.locator('#sidebarToggle')).toBeHidden();
  const subTrigger = page.locator('#subMenuBtn');
  await subTrigger.click();
  await expect(subTrigger).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('#subUrl')).toContainText('/sub/');
  // 未发布时订阅接口返回 409，不提供二维码和一键导入。
  await expect(page.locator('#subQrEmpty')).toBeVisible();
  await expect(page.locator('#subQrBlock')).toBeHidden();
  await expect(page.locator('#subOpenApp')).toBeHidden();
  await expect(page.locator('#subCopyBtn')).toBeVisible();
  await page.locator('#userAvatar').click();
  await expect(page.locator('#subPopover')).toBeHidden();
  await page.locator('#userAvatar').click();
  await subTrigger.click();
  await page.keyboard.press('Escape');
  await expect(subTrigger).toHaveAttribute('aria-expanded', 'false');
  await expect(subTrigger).toBeFocused();

  await page.locator('#step-tab-3').click();
  await page.locator('#ruleSource').selectOption('dustinwin规则');
  await waitForSaved(page);

  // 基础规则预览从实际第一条开始，含内置规则。
  const flowRows = page.locator('#ruleFlow [data-rule-seq]');
  await expect(page.locator('#providerTargetsPanel .target-name').first()).toHaveText('xn--ngstr-lra8j.com');

  await expect(page.locator('#cancelRuleEditBtn')).toBeHidden();
  await page.locator('#ruleType').selectOption('IP-CIDR');
  await expect(page.locator('#ruleNoResolveWrap')).toBeVisible();
  await page.locator('#ruleValue').fill('10.1.0.0/16');
  await page.locator('#ruleNoResolve').check();
  await page.locator('#ruleTarget').fill('DIRECT');
  await page.locator('#addRuleBtn').click();
  await expect(page.locator('#ruleList .rule-item')).toHaveCount(1);
  // 重复规则被拦截。
  await page.locator('#ruleValue').fill('10.1.0.0/16');
  await page.locator('#ruleNoResolve').check();
  await page.locator('#addRuleBtn').click();
  await expect(page.locator('#ruleList .rule-item')).toHaveCount(1);
  // 编辑就地替换，不改变条数。
  await page.locator('#ruleList .rule-item').getByRole('button', { name: '编辑' }).click();
  await expect(page.locator('#ruleValue')).toHaveValue('10.1.0.0/16');
  await expect(page.locator('#cancelRuleEditBtn')).toBeVisible();
  await expect(page.locator('#ruleNoResolve')).toBeChecked();
  await page.locator('#ruleValue').fill('10.2.0.0/16');
  await page.locator('#addRuleBtn').click();
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toEqual(['IP-CIDR,10.2.0.0/16,DIRECT,no-resolve']);

  // 两种顺序的规则集分别落到基础规则前后（只读展示）。
  for (const [alias, order, target] of [['flow-first', '优先 (覆盖)', 'Proxy'], ['flow-last', '追加', 'DIRECT']]) {
    await page.locator('#rulesetAlias').fill(alias);
    await page.locator('#rulesetUrl').fill(`http://127.0.0.1:9/${alias}.yaml`);
    await page.locator('#rulesetOrder').selectOption(order);
    await page.locator('#rulesetTarget').selectOption(target);
    await page.locator('#rulesetSaveBtn').click();
    await waitForSaved(page);
    await expect(page.locator('#rulesetPanel .ruleset-name').filter({ hasText: alias })).toHaveCount(1);
  }
  await page.locator('#ruleTarget').fill('Proxy');
  await page.locator('#ruleType').selectOption('DOMAIN');
  await page.locator('#ruleValue').fill('flow.example.com');
  await page.locator('#addRuleBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#rulesetFirstFlow .target-name')).toHaveText('flow-first');
  await expect(page.locator('#rulesetLastFlow .target-name')).toHaveText('flow-last');

  // 默认兜底不展示；通过 MATCH 规则自定义后才出现在列表末尾。
  await expect(page.locator('#ruleFallback')).toBeHidden();
  await page.locator('#ruleType').selectOption('MATCH');
  await page.locator('#ruleTarget').fill('DIRECT');
  await page.locator('#addRuleBtn').click();
  await expect(page.locator('#ruleFallback .rule-target')).toHaveText('→ DIRECT');
  await waitForSaved(page);
  expect(await state(page, () => window.v2State.config.custom_rules)).toContain('MATCH,DIRECT');
  await expect(page.locator('#ruleList .rule-item')).toHaveCount(2);
  await expect(page.locator('#ruleCount')).toHaveText('2');

  // 显示的每一行与校验返回的 rules 对应，序号把省略的基础规则算在内。
  const shownRules = await flowRows.evaluateAll((rows) => rows.map((row, index) => {
    const seq = row.querySelector('.rule-idx').textContent;
    const type = row.querySelector('.rule-type').textContent;
    const select = row.querySelector('select');
    const target = select ? select.value : row.querySelector('.rule-target').textContent.replace('→ ', '');
    const nameNode = row.querySelector('.target-name');
    const valueNode = row.querySelector('.rule-value');
    const value = type === 'MATCH' ? '' : (nameNode ? nameNode.textContent : valueNode.firstChild.textContent);
    const noResolve = Boolean(row.querySelector('.rule-tag'));
    return { seq, index, rule: [type, value, target].filter(Boolean).join(',') + (noResolve ? ',no-resolve' : '') };
  }));
  await page.locator('#step-tab-4').click();
  await page.locator('#validateBtn').click();
  await expect.poll(() => state(page, () => Boolean(window.v2State.validation && window.v2State.validation.yaml)), { timeout: 30_000 }).toBe(true);
  const yamlText = await state(page, () => window.v2State.validation.yaml);
  const rulesBlock = yamlText.split(/^rules:\n/m)[1].split(/^[^\s-]/m)[0];
  const yamlRules = rulesBlock.split('\n').map((line) => line.trim()).filter((line) => line.startsWith('- ')).map((line) => line.slice(2).replace(/^['"]|['"]$/g, ''));
  // 自定义 2 条 + 优先规则集 1 条 + 基础规则预览 4 条在前，追加规则集和兜底在后。
  const shownHead = shownRules.slice(0, 7);
  const shownTail = shownRules.slice(7);
  expect(shownHead.map((item) => item.rule)).toEqual(yamlRules.slice(0, 7));
  expect(shownTail.map((item) => item.rule)).toEqual(yamlRules.slice(-2));
  shownHead.forEach((item, index) => expect(item.seq).toBe(String(index + 1).padStart(2, '0')));
  shownTail.forEach((item, index) => expect(item.seq).toBe(String(yamlRules.length - 1 + index).padStart(2, '0')));
  await expect(page.locator('#ruleSourceStatus')).toHaveText(`共 ${yamlRules.length} 条规则`);
  expect(yamlRules[yamlRules.length - 1]).toBe('MATCH,DIRECT');
  expect(yamlRules[0]).toBe('IP-CIDR,10.2.0.0/16,DIRECT,no-resolve');

  // 无基础规则时默认没有兜底并提示。
  await page.locator('#step-tab-3').click();
  await page.locator('#ruleFallback').getByRole('button', { name: '删除' }).click();
  await expect(page.locator('#ruleFallback')).toBeHidden();
  await page.locator('#ruleSource').selectOption('none');
  await waitForSaved(page);
  await expect(page.locator('#providerTargetsPanel')).toBeHidden();
  await expect(page.locator('#ruleFallback .rule-warn')).toContainText('直连');

  // 已废弃或重复的字段不再暴露；软路由模式隐藏不会写入 YAML 的分组（含依赖开关的子字段）。
  for (const key of ['generation_profile', 'is_desktop', 'optional_globals_v2', 'openclash_preset']) {
    await expect(page.locator(`#globalSchemaPanel [data-field-key="${key}"]`)).toHaveCount(0);
  }
  await page.locator('#modeDesktopBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#globalSchemaPanel details[data-group="dns"]')).toBeVisible();
  await page.locator('#modeRouterBtn').click();
  await waitForSaved(page);
  for (const group of ['basic', 'tun', 'dns', 'sniffer']) {
    await expect(page.locator(`#globalSchemaPanel details[data-group="${group}"]`)).toBeHidden();
  }
  await page.locator('#modeDesktopBtn').click();
  await waitForSaved(page);
  await expect(page.locator('#globalSchemaPanel details[data-group="dns"]')).toBeVisible();
  tracker.assertClean();
});

test('V2 VPS 回落组卡片：开关、合并建议、改名、主备、排序窗口、单节点分区', async ({ page }) => {
  test.setTimeout(120_000);
  const tracker = trackPageFailures(page);
  // 健康检测在服务器上真连节点，测试里用固定结果代替。
  let healthCalls = 0;
  let upstreamMissing = false;
  await page.route('**/api/nodes/health', async (route) => {
    healthCalls += 1;
    await route.fulfill({ json: { enabled: true, checked_at: 1, results: {
      'VpsA-HY2': 'down', 'VpsA-AnyTLS': 'ok', 'VpsB-TUIC': 'down', 'VpsB-VLESS': 'ok',
      Solo: upstreamMissing ? 'skipped' : 'down',
    }, reasons: upstreamMissing ? { Solo: 'upstream' } : {} } });
  });
  await page.goto(`${baseURL}/`, { waitUntil: 'domcontentloaded' });
  await signInViaForm(page, adminUsername, adminPassword);
  const username = `vps-${Date.now()}`;
  await createPlainUser(page, username, temporaryUserPassword);
  await page.locator('#userAvatar').click();
  await page.locator('#userDropdown').getByRole('button', { name: /退出/ }).click();
  await signInViaForm(page, username, temporaryUserPassword);

  const yaml = [
    'proxies:',
    '  - {name: VpsA-HY2, type: hysteria2, server: 1.1.1.1, port: 443, password: p}',
    '  - {name: VpsA-AnyTLS, type: anytls, server: 1.1.1.1, port: 8443, password: p}',
    '  - {name: Solo, type: ss, server: 2.2.2.2, port: 8388, cipher: aes-128-gcm, password: p}',
    '  - {name: VpsB-TUIC, type: tuic, server: 3.3.3.3, port: 443, uuid: 00000000-0000-0000-0000-000000000001, password: p}',
    '  - {name: VpsB-VLESS, type: vless, server: 3.3.3.3, port: 443, uuid: 00000000-0000-0000-0000-000000000001}',
  ].join('\n') + '\n';
  const importResponse = await importMethod(page, 'yaml', yaml);
  expect(importResponse.status()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();

  const panel = page.locator('#vpsPanel');
  const gc = () => state(page, () => window.v2State.config.global_config);
  const gridNames = () => page.locator('#nodeGrid .node-card:not([hidden]) .node-name').allTextContents();
  // 未开启：只给建议，不改草稿；单节点区没有分隔标题和标记。
  await expect(panel.locator('.vps-head')).toContainText('未开启');
  await expect(panel.locator('.vps-banner')).toContainText('VpsA');
  expect((await gc()).dual_protocol_groups).toBeUndefined();
  await expect(page.locator('#singleNodeDivider')).toBeHidden();
  await panel.getByRole('button', { name: '开启并合并' }).click();
  await waitForSaved(page);
  expect((await gc()).dual_protocol_fallback).toBe(true);
  expect((await gc()).dual_protocol_groups).toEqual([
    { name: 'VpsA', members: ['VpsA-HY2', 'VpsA-AnyTLS'] },
    { name: 'VpsB', members: ['VpsB-TUIC', 'VpsB-VLESS'] },
  ]);
  const cards = panel.locator('.vps-card');
  await expect(cards).toHaveCount(2);
  await expect(panel.locator('.vps-banner')).toHaveCount(0);
  // 单节点区：只列未入组的节点，带“单节点”标记和分隔标题。
  await expect(page.locator('#singleNodeDivider')).toContainText('单节点');
  await expect(page.locator('#singleNodeDivider')).toContainText('1 个');
  expect(await gridNames()).toEqual(['Solo']);
  await expect(page.locator('#nodeGrid .node-card:not([hidden]) .vps-status.single')).toHaveText('单节点');

  // 默认主用协议在 VPS 区设置。
  await panel.locator('.vps-priority').selectOption('tcp');
  await waitForSaved(page);
  expect((await gc()).dual_protocol_priority).toBe('tcp');

  // 设主用、改名（与节点重名被拒）。
  const cardA = cards.first();
  await cardA.locator('.vps-member').nth(1).getByRole('button', { name: '设主用' }).click();
  await waitForSaved(page);
  expect((await gc()).dual_protocol_groups[0].members).toEqual(['VpsA-AnyTLS', 'VpsA-HY2']);
  const nameInput = cardA.locator('.vps-name-input');
  await nameInput.fill('Solo');
  await nameInput.press('Enter');
  await expect(page.locator('.toast').last()).toContainText('不能与节点重名');
  await expect(nameInput).toHaveValue('VpsA');
  await nameInput.fill('香港');
  await nameInput.press('Enter');
  await waitForSaved(page);
  expect((await gc()).dual_protocol_groups[0].name).toBe('香港');

  // 健康圆点：绿点可用、红点闪烁不可用；组：主用可用为绿，主用不可用但备用可用为黄。
  await page.locator('#healthCheckBtn').click();
  await expect(page.locator('#healthText')).toContainText('秒前');
  expect(healthCalls).toBeGreaterThan(0);
  const dot = (selector) => page.locator(`${selector} .health-dot`).first();
  await expect(dot('.vps-card[data-card="香港"] .vps-card-head')).toHaveClass(/is-ok/);
  await expect(dot('.vps-card[data-card="VpsB"] .vps-card-head')).toHaveClass(/is-warn/);
  await expect(dot('.vps-member[data-member="VpsB-TUIC"]')).toHaveClass(/is-down/);
  await expect(dot('.vps-member[data-member="VpsB-VLESS"]')).toHaveClass(/is-ok/);
  await expect(dot('#nodeGrid .node-card[data-node-name="Solo"]')).toHaveClass(/is-down/);
  // 只显示 UDP / TCP，不显示地址、延迟和来源；成员按钮都保留。
  await expect(panel.locator('.vps-member[data-member="VpsB-TUIC"] .node-transport')).toHaveText('UDP');
  await expect(panel.locator('.vps-member[data-member="VpsB-VLESS"] .node-transport')).toHaveText('TCP');
  await expect(page.locator('#nodeGrid .node-card[data-node-name="Solo"] .node-transport')).toHaveText('TCP');
  await expect(panel).not.toContainText('3.3.3.3');
  await expect(page.locator('#nodeGrid')).not.toContainText('2.2.2.2');
  await expect(page.locator('#nodeGrid')).not.toContainText('来源');
  await expect(panel).not.toContainText('ms');
  const backup = panel.locator('.vps-member[data-member="VpsB-VLESS"]');
  for (const name of ['设主用', '编辑', '移出']) await expect(backup.getByRole('button', { name })).toBeVisible();
  await expect(panel.locator('.vps-card[data-card="VpsB"]').getByRole('button', { name: '拆分' })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath('health-cards.png'), clip: await page.locator('#step2 .panel').first().boundingBox() });
  await page.locator('#nodeGrid').screenshot({ path: test.info().outputPath('health-single.png') });
  upstreamMissing = true;
  await page.locator('#healthCheckBtn').click();
  await expect(dot('#nodeGrid .node-card[data-node-name="Solo"]')).toHaveAttribute('aria-label', /上游不存在或无法检测/);

  // 排序窗口：VPS 组与单节点混排，顺序 = 客户端顺序；排序只改节点列表，不改分组定义。
  const sortPanel = page.locator('#sortPanel');
  const sortNames = () => sortPanel.locator('.sort-name').allTextContents();
  const proxyNames = () => state(page, () => window.v2State.config.proxies.map((node) => node.name));
  await expect(sortPanel).toBeVisible();
  expect(await sortNames()).toEqual(['香港', 'Solo', 'VpsB']);
  await expect(sortPanel.locator('.sort-tag')).toHaveText(['VPS', '单', 'VPS']);
  // 从卡片手柄拖动时，单节点留在原位置，组内主备不变，刷新后仍然有效。
  const leaf = name => panel.locator(`.vps-list [data-card="${name}"]`);
  const beforeDrag = (await gc()).dual_protocol_groups;
  await leaf('VpsB').locator('.vps-card-grip').dragTo(leaf('香港'));
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['VpsB', 'Solo', '香港']);
  expect((await gc()).dual_protocol_groups).toEqual(beforeDrag);
  await page.reload();
  await page.locator('#step-tab-2').click();
  await expect(cards.first()).toHaveAttribute('data-card', 'VpsB');
  expect(await sortNames()).toEqual(['VpsB', 'Solo', '香港']);
  await leaf('VpsB').locator('.vps-card-grip').press('ArrowRight');
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['香港', 'Solo', 'VpsB']);
  expect((await gc()).dual_protocol_groups).toEqual(beforeDrag);
  // 拖动：把 VpsB 拖到最前面，组内成员一起挪动且保持主备顺序。
  await sortPanel.locator('.sort-item', { hasText: 'VpsB' }).dragTo(sortPanel.locator('.sort-item', { hasText: '香港' }), { targetPosition: { x: 40, y: 4 } });
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['VpsB', '香港', 'Solo']);
  expect(await proxyNames()).toEqual(['VpsB-TUIC', 'VpsB-VLESS', 'VpsA-HY2', 'VpsA-AnyTLS', 'Solo']);
  expect((await gc()).dual_protocol_groups.map((group) => group.name)).toEqual(['香港', 'VpsB']);
  await expect(cards.first()).toHaveAttribute('data-card', 'VpsB');
  // ↑ 按钮：单节点 Solo 上移到 香港 前面。
  await sortPanel.locator('.sort-item', { hasText: 'Solo' }).getByRole('button', { name: /上移一位/ }).click();
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['VpsB', 'Solo', '香港']);
  expect(await proxyNames()).toEqual(['VpsB-TUIC', 'VpsB-VLESS', 'Solo', 'VpsA-HY2', 'VpsA-AnyTLS']);
  // 键盘连续操作：↑ 后焦点仍在同一条目的按钮上。
  await expect(sortPanel.locator('.sort-item', { hasText: 'Solo' }).getByRole('button', { name: /上移一位/ })).toBeFocused();
  // 滚动页面时排序窗口固定在视口内（sticky）。
  // 模拟节点很多：把网格撑高，再滚到布局中段。
  await page.evaluate(() => {
    document.getElementById('nodeGrid').style.minHeight = '3000px';
    const top = document.querySelector('.node-layout').getBoundingClientRect().top + window.scrollY;
    window.scrollTo(0, top + 1200);
  });
  await expect(async () => {
    const box = await sortPanel.boundingBox();
    expect(box.y).toBeGreaterThanOrEqual(60);
    expect(box.y).toBeLessThan(120);
  }).toPass();
  await page.evaluate(() => { document.getElementById('nodeGrid').style.minHeight = ''; window.scrollTo(0, 0); });
  // 悬停排序行会高亮对应卡片。
  await sortPanel.locator('.sort-item', { hasText: 'Solo' }).hover();
  await expect(page.locator('#nodeGrid .node-card.sort-hl')).toContainText('Solo');
  await page.mouse.move(5, 300);

  // 成员行“编辑”打开对应节点的表单。
  await panel.locator('.vps-member', { hasText: 'VpsB-TUIC' }).getByRole('button', { name: '编辑' }).click();
  await expect(page.locator('#nodeFormTitle')).toHaveText(/编辑节点 · tuic/);
  await page.locator('#cancelNodeBtn').click();

  await page.screenshot({ path: test.info().outputPath('vps-panel.png'), fullPage: false, clip: await page.locator('#step2 .panel').first().boundingBox() });

  // 关闭回落：分组保留，所有节点回到单节点区（不再显示标记）。
  await panel.getByRole('button', { name: '关闭回落' }).click();
  await waitForSaved(page);
  expect((await gc()).dual_protocol_fallback).toBe(false);
  expect((await gc()).dual_protocol_groups).toHaveLength(2);
  await expect(panel.locator('.vps-banner')).toContainText('暂不生成');
  await expect(page.locator('#singleNodeDivider')).toBeHidden();
  expect((await gridNames()).length).toBe(5);
  await expect(page.locator('#nodeGrid .vps-status.single')).toHaveCount(0);
  // 关闭时排序窗口仍可用，全部按单节点列出。
  expect(await sortNames()).toEqual(['VpsB-TUIC', 'VpsB-VLESS', 'Solo', 'VpsA-HY2', 'VpsA-AnyTLS']);
  await panel.getByRole('button', { name: '开启双协议回落' }).click();
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['VpsB', 'Solo', '香港']);

  // 单节点的上移/下移跳过隐藏的已入组节点。再加一个单节点，让 Solo2 与 Solo 之间隔着入组节点。
  await page.locator('#step-tab-1').click();
  const added = await importMethod(page, 'yaml', 'proxies:\n  - {name: Solo2, type: ss, server: 4.4.4.4, port: 8388, cipher: aes-128-gcm, password: p}\n');
  expect(added.status()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();
  expect(await gridNames()).toEqual(['Solo', 'Solo2']);
  await page.locator('#nodeGrid .node-card', { hasText: 'Solo2' }).getByRole('button', { name: '上移' }).click();
  await waitForSaved(page);
  expect(await gridNames()).toEqual(['Solo2', 'Solo']);
  expect(await sortNames()).toEqual(['VpsB', 'Solo2', '香港', 'Solo']);

  // 窄屏：排序窗口收成「排序」按钮，点开是抽屉。
  await page.setViewportSize({ width: 820, height: 900 });
  await expect(page.locator('#sortToggleBtn')).toBeVisible();
  await expect(sortPanel).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.locator('#sortToggleBtn').click();
  await expect(sortPanel).toBeInViewport({ ratio: 1 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: test.info().outputPath('sort-drawer.png') });
  // 抽屉里点 ↓ 后抽屉保持打开；Esc 收起。
  await sortPanel.locator('.sort-item', { hasText: 'VpsB' }).getByRole('button', { name: /下移一位/ }).click();
  await waitForSaved(page);
  expect(await sortNames()).toEqual(['Solo2', 'VpsB', '香港', 'Solo']);
  await expect(sortPanel).toBeInViewport({ ratio: 1 });
  await page.keyboard.press('Escape');
  await expect(sortPanel).toBeHidden();
  await page.locator('#sortToggleBtn').click();
  await sortPanel.getByRole('button', { name: '收起排序窗口' }).click();
  await expect(sortPanel).toBeHidden();
  await page.setViewportSize({ width: 1440, height: 900 });

  // 拆分：分组移除，服务端重新给出合并建议。
  await panel.locator('.vps-card[data-card="VpsB"]').getByRole('button', { name: '拆分' }).click();
  await waitForSaved(page);
  expect((await gc()).dual_protocol_groups.map((group) => group.name)).toEqual(['香港']);
  await expect(panel.locator('.vps-banner')).toContainText('VpsB');
  await expect(panel.getByRole('button', { name: '全部合并' })).toBeVisible();
  tracker.assertClean();
});

test('V2 手动组合三台 VPS，保存、改名、调整回落顺序和拆分', async ({ page }) => {
  const tracker = trackPageFailures(page);
  await page.route('**/api/nodes/health', route => route.fulfill({ json: {
    enabled: true, checked_at: 1, results: { 'ALI1-HY2': 'down', 'ALI1-TCP': 'down', 'ALI2-HY2': 'down',
      'ALI2-TCP': 'down', 'ALI3-HY2': 'ok', 'ALI3-TCP': 'ok', 'Hw-HY2': 'ok', 'Hw-TCP': 'ok', Solo: 'ok' },
  } }));
  await page.goto(baseURL);
  await signInViaForm(page, adminUsername, adminPassword);
  const username = `combined-${Date.now()}`;
  await createPlainUser(page, username, temporaryUserPassword);
  await page.locator('#userAvatar').click();
  await page.locator('#userDropdown').getByRole('button', { name: /退出/ }).click();
  await signInViaForm(page, username, temporaryUserPassword);
  const proxies = [1, 2, 3].flatMap(i => [
    { name: `ALI${i}-HY2`, type: 'hysteria2', server: `ali${i}.example.org`, port: 443, password: 'p' },
    { name: `ALI${i}-TCP`, type: 'http', server: `ali${i}.example.org`, port: 8443 },
  ]);
  proxies.push({ name: 'Solo', type: 'http', server: 'solo.example.org', port: 8443 });
  proxies.push(...proxies.slice(0, 2).map(node => ({
    ...node, name: node.name.replace('ALI1', 'Hw'), server: 'hw.example.org',
  })));
  expect((await importMethod(page, 'yaml', JSON.stringify({ proxies }))).status()).toBe(200);
  await waitForSaved(page);
  await page.locator('#step-tab-2').click();
  const panel = page.locator('#vpsPanel');
  const combo = panel.locator('.vps-combined');
  const sort = page.locator('#sortPanel .sort-name');
  const name = combo.locator('.vps-name-input');
  const add = combo.getByLabel('添加 VPS 组到组合');
  await panel.getByText('开启并合并').click();
  await waitForSaved(page);
  await panel.getByText('＋ 新建组合', { exact: true }).click();
  await name.fill('ALI');
  await name.press('Enter');
  // 组内两个节点都离线，仍可选中、保存及发布。
  await page.locator('#healthCheckBtn').click();
  const offline = add.locator('option[value="ALI1"]');
  await expect(offline).toHaveText('ALI1（离线）');
  await expect(offline).toBeEnabled();
  await add.selectOption('ALI1');
  await expect(sort).toHaveText(['ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await add.selectOption('ALI3');
  await waitForSaved(page);
  await page.reload();
  await page.locator('#step-tab-2').click();
  await expect(sort).toHaveText(['ALI', 'ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await expect(add.locator('option[value="ALI2"]')).toHaveText('ALI2（离线）');
  await add.selectOption({ label: 'ALI2（离线）' });
  await expect(combo.locator('.vps-member-name')).toHaveText(['ALI1', 'ALI3', 'ALI2']);
  await expect(combo.getByText('自动优选', { exact: true })).toBeVisible();
  await expect(combo.getByText('设主用')).toHaveCount(0);
  await combo.locator('[data-member="ALI2"]').getByText('上移').click();
  await waitForSaved(page);
  await expect(sort).toHaveText(['ALI', 'ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await expect(page.locator('#sortPanel .sort-tag')).toHaveText(['组合', 'VPS', 'VPS', 'VPS', '单', 'VPS']);
  await expect(panel.locator('section .vps-title')).toHaveText(['多 VPS 回落组', 'VPS 回落组']);
  await expect(panel.locator('.vps-leaf-panel .vps-card')).toHaveCount(4);
  await expect(panel.locator('.vps-combo-panel .vps-card')).toHaveCount(1);
  await expect(page.locator('#nodeSummary')).toContainText('4 个 VPS 组 · 1 个组合');
  const dragCard = (from, to) => panel.locator(`[data-card="${from}"] .vps-card-grip`).dragTo(panel.locator(`[data-card="${to}"]`));
  await panel.locator('.vps-leaf-panel').evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
  await dragCard('ALI3', 'ALI1');
  await expect(sort).toHaveText(['ALI', 'ALI3', 'ALI1', 'ALI2', 'Solo', 'Hw']);
  await expect(combo.locator('.vps-member-name')).toHaveText(['ALI1', 'ALI2', 'ALI3']);
  // 在窄屏使用触摸手势恢复原顺序。
  const viewport = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 1200 });
  const touch = await page.context().newCDPSession(page);
  const grip = name => panel.locator(`[data-card="${name}"] .vps-card-grip`);
  await grip('ALI1').evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
  const point = async name => {
    const { x, y, width, height } = await grip(name).boundingBox();
    return { x: x + width / 2, y: y + height / 2 };
  };
  const start = await point('ALI3');
  const end = await point('ALI2');
  await touch.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [start] });
  await touch.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: [end] });
  await touch.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
  await touch.detach();
  await page.setViewportSize(viewport);
  await expect(sort).toHaveText(['ALI', 'ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await page.getByLabel('把 ALI 下移一位').click();
  await waitForSaved(page);
  await expect(sort).toHaveText(['ALI1', 'ALI', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await page.getByLabel('把 ALI 上移一位').click();
  await waitForSaved(page);
  await expect(sort).toHaveText(['ALI', 'ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await expect(add.locator('option')).toHaveText(['＋ 添加 VPS 组…', 'Hw']);
  await expect(panel.getByText('＋ 新建组合', { exact: true })).toBeDisabled();
  await page.reload();
  await page.locator('#step-tab-2').click();
  await expect(name).toHaveValue('ALI');
  const rows = combo.locator('.vps-member-name');
  await expect(rows).toHaveText(['ALI1', 'ALI2', 'ALI3']);
  await expect(combo.locator('.vps-card-head .health-dot')).toHaveClass(/is-ok/);
  await page.setViewportSize({ width: 1640, height: 1120 });
  const banner = page.locator('#step2 .step-banner');
  await expect(banner.getByRole('heading', { name: '节点管理' })).toBeVisible();
  await expect(banner.locator('#nodeSummary')).toContainText('4 个 VPS 组 · 1 个组合');
  await expect(banner.locator('.sb-num')).toHaveText('02');
  await expect(banner.locator('.sb-desc')).toContainText('检测连通性');
  await banner.screenshot({ path: test.info().outputPath('banner-light.png'), animations: 'disabled' });
  expect((await banner.boundingBox()).height).toBeLessThanOrEqual(100);
  await page.locator('#step2').screenshot({ path: test.info().outputPath('combined.png'), animations: 'disabled' });
  await page.locator('#themeToggle').click();
  await banner.screenshot({ path: test.info().outputPath('banner-dark.png'), animations: 'disabled' });
  await page.locator('#themeToggle').click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(banner.locator('#nodeSummary')).toBeVisible();
  await expect(banner.locator('.sb-num')).toBeHidden();
  await expect(banner.locator('.sb-desc')).toBeVisible();
  expect(await banner.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
  await page.screenshot({ path: test.info().outputPath('banner-mobile.png'), animations: 'disabled' });
  await page.setViewportSize({ width: 1640, height: 1120 });
  await expect(page.locator('#sortPanel')).toBeVisible();
  await page.locator('#nodeSearch').fill('ali1.example.org');
  await expect(panel.locator('.vps-leaf-panel .vps-card:visible')).toHaveCount(1);
  await expect(banner.locator('#nodeSummary')).toContainText('匹配 2 个节点');
  await expect(panel.locator('[data-card="ALI1"]')).toBeVisible();
  await expect(combo).toBeVisible();
  await page.locator('#nodeSearch').fill('');
  await expect(panel.locator('.vps-leaf-panel .vps-card:visible')).toHaveCount(4);
  const restore = page.locator('#sortPanel').getByRole('button', { name: '一键恢复' });
  const removeEntry = (entry) => page.getByRole('button', { name: '从客户端顺序删除 ' + entry, exact: true });
  await expect(restore).toBeDisabled();
  await removeEntry('ALI').click();
  await expect(sort).toHaveText(['ALI1', 'ALI2', 'ALI3', 'Solo', 'Hw']);
  await restore.click();
  await removeEntry('ALI1').click();
  await removeEntry('ALI2').click();
  await removeEntry('ALI3').click();
  await removeEntry('Solo').click();
  await waitForSaved(page);
  await page.reload();
  await page.locator('#step-tab-2').click();
  await expect(sort).toHaveText(['ALI', 'Hw']);
  await expect(rows).toHaveText(['ALI1', 'ALI2', 'ALI3']);
  await expect(page.locator('#nodeGrid .node-card:visible .node-name')).toHaveText(['Solo']);
  await expect(restore).toBeEnabled();
  await page.getByLabel('把 Hw 上移一位').click();
  await waitForSaved(page);
  await expect(sort).toHaveText(['Hw', 'ALI']);
  await page.locator('.node-layout').screenshot({ path: test.info().outputPath('filtered.png'), animations: 'disabled' });
  await page.locator('#step-tab-4').click();
  await page.locator('#validateBtn').click();
  await expect(page.locator('#validationStatus')).toContainText('结构检查通过');
  await page.locator('#publishBtn').click();
  await expect(page.locator('#subscriptionCardStatus')).toHaveText('● 已发布');
  const published = await page.request.get(await page.locator('#subUrl').textContent());
  expect(published.status()).toBe(200);
  const body = await published.text();
  expect(body).toContain('- name: Proxy\n  type: select\n  proxies:\n  - Auto - UrlTest\n  - DIRECT\n  - Hw\n  - ALI\n  - 单协议节点\n');
  expect(body).toContain([
    '- name: ALI', '  type: url-test', '  proxies:',
    ...proxies.slice(0, 6).map(node => '  - ' + node.name),
  ].join('\n'));
  await page.locator('#step-tab-2').click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await expect(page.locator('#sortPanel')).toBeHidden();
  await page.locator('#sortToggleBtn').click();
  await expect(sort).toHaveText(['Hw', 'ALI']);
  await removeEntry('Hw').click();
  await expect(removeEntry('ALI')).toBeDisabled();
  await restore.click();
  await waitForSaved(page);
  await expect(sort).toHaveText(['Hw', 'ALI1', 'ALI2', 'ALI3', 'Solo', 'ALI']);
  await page.locator('#sortPanel').screenshot({ path: test.info().outputPath('restored.png'), animations: 'disabled' });
  await page.getByLabel('收起排序窗口').click();
  await expect(page.locator('#sortPanel')).toBeHidden();
  await combo.evaluate(card => card.scrollIntoView({ block: 'center', behavior: 'instant' }));
  await combo.screenshot({ path: test.info().outputPath('mobile.png'), animations: 'disabled' });
  await combo.locator('[data-member="ALI3"]').getByText('上移').click();
  await expect(rows).toHaveText(['ALI1', 'ALI3', 'ALI2']);
  await combo.locator('[data-member="ALI3"]').getByText('上移').click();
  await expect(rows).toHaveText(['ALI3', 'ALI1', 'ALI2']);
  const first = panel.locator('[data-card="ALI1"] .vps-name-input');
  await first.fill('ALI-HK');
  await first.press('Enter');
  await waitForSaved(page);
  await expect(rows).toHaveText(['ALI3', 'ALI-HK', 'ALI2']);
  await combo.getByLabel('把 ALI2 移出该 VPS 组').click();
  await expect(add.locator('option')).toHaveText(['＋ 添加 VPS 组…', /^ALI2/, 'Hw']);
  await panel.locator('[data-card="ALI-HK"]').getByText('拆分').click();
  await waitForSaved(page);
  await expect(rows).toHaveText(['ALI3']);
  await combo.getByText('拆分').click();
  await waitForSaved(page);
  await expect(combo).toHaveCount(0);
  await expect(panel.locator('.vps-card')).toHaveCount(3);
  tracker.assertClean();
});


test('V2 节点弹窗：协议切换、独立输入、取消、焦点和窄屏保存', async ({ page }) => {
  const tracker = trackPageFailures(page);
  await page.goto(baseURL);
  await signInViaForm(page, adminUsername, adminPassword);
  await page.locator('#step-tab-2').click();
  await expect(page.locator('#protocolPills, #step2 [data-protocol]')).toHaveCount(0);
  const opener = page.getByRole('button', { name: '手动添加节点' });
  const dialog = page.getByRole('dialog', { name: '手动添加节点' });
  const protocol = dialog.getByLabel('协议类型');
  const field = key => dialog.locator(`[data-field-key="${key}"]`);
  const previous = await state(page, () => window.v2State.config.proxies.length);
  await page.locator('#nodeSearch').fill('unrelated');
  await opener.click();
  await expect(dialog).toBeVisible();
  await expect(protocol).toBeFocused();
  expect(await dialog.evaluate(el => el.matches(':modal'))).toBe(true);
  await expect(protocol.locator('option')).toHaveCount(9);
  await field('node_name').fill('SS-临时');
  await dialog.getByLabel('密码 *', { exact: true }).fill('sample-for-ui');
  await protocol.selectOption('vless');
  await expect(field('node_name')).toHaveValue('');
  await expect(field('node_uuid')).toBeVisible();
  await field('node_name').fill('VLESS-临时');
  await protocol.selectOption('ss');
  await expect(field('node_name')).toHaveValue('SS-临时');
  await expect(dialog.getByLabel('密码 *', { exact: true })).toHaveValue('sample-for-ui');
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(opener).toBeFocused();
  await expect(page.locator('#nodeSchemaFields [data-field-key]')).toHaveCount(0);
  expect(await state(page, () => window.v2State.config.proxies.length)).toBe(previous);
  await opener.click();
  await expect(field('node_name')).toHaveValue('');
  await expect(dialog.getByLabel('密码 *', { exact: true })).toHaveValue('');
  await page.setViewportSize({ width: 1366, height: 900 });
  await page.screenshot({ path: test.info().outputPath('add.png'), animations: 'disabled' });
  for (const type of ['ssr', 'vless', 'vmess', 'anytls', 'trusttunnel', 'tuic', 'hysteria2', 'trojan']) {
    await protocol.selectOption(type);
    await expect(field('node_name')).toBeVisible();
    expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  }
  await dialog.getByLabel('关闭节点弹窗').click();
  await expect(opener).toBeFocused();
  await page.locator('#themeToggle').click();
  await opener.click();
  await protocol.selectOption('vless');
  await page.screenshot({ path: test.info().outputPath('dark.png'), animations: 'disabled' });
  await page.keyboard.press('Escape');
  await page.locator('#themeToggle').click();
  await page.setViewportSize({ width: 375, height: 740 });
  await opener.click();
  await protocol.selectOption('hysteria2');
  await expect(field('enable_port_hopping')).toBeChecked();
  await page.screenshot({ path: test.info().outputPath('narrow.png'), animations: 'disabled' });
  expect(await dialog.locator('#nodeFormBody').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await expect(dialog.getByText('保存节点草稿')).toBeInViewport();
  await protocol.selectOption('trojan');
  await field('node_name').fill('Modal-Test');
  await field('node_server').fill('modal.example.org');
  await dialog.getByLabel('密码 *', { exact: true }).fill('example');
  await dialog.getByText('保存节点草稿').click();
  await expect(dialog).toHaveCount(0);
  await waitForSaved(page);
  await expect(page.locator('#nodeSearch')).toHaveValue('');
  await expect(page.locator('#nodeGrid .node-card:visible', { hasText: 'Modal-Test' })).toHaveCount(1);
  expect(await state(page, () => window.v2State.config.proxies.find(p => p.name === 'Modal-Test')?.type)).toBe('trojan');
  tracker.assertClean();
});

test('V2 四步横幅：图标、编号、功能说明和窄屏布局', async ({ page }) => {
  await page.goto(baseURL);
  await signInViaForm(page, adminUsername, adminPassword);
  const titles = ['导入节点', '节点管理', '规则与全局设置', '校验与发布'];
  for (const width of [1440, 375]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [index, title] of titles.entries()) {
      const step = index + 1;
      await page.locator('#step-tab-' + step).click();
      const banner = page.locator('#step' + step + ' .step-banner');
      await expect(banner.getByRole('heading', { name: title })).toBeVisible();
      await expect(banner.locator('.sb-desc')).toBeVisible();
      await expect(banner.locator('.sb-ico svg')).toBeVisible();
      await expect(banner.locator('.sb-num')).toHaveText('0' + step);
      expect(await banner.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
      if (width > 720) {
        expect((await banner.boundingBox()).height).toBeLessThanOrEqual(100);
        await expect(banner.locator('.sb-links')).toBeVisible();
      } else {
        await expect(banner.locator('.sb-links')).toBeHidden();
        await expect(banner.locator('.sb-num')).toBeHidden();
      }
      await banner.screenshot({path: test.info().outputPath(`step-${step}-${width}.png`), animations: 'disabled'});
    }
  }
});
