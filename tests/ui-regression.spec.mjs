import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';

const baseURL = process.env.UI_BASE_URL || 'http://127.0.0.1:18501';
const apiBaseURL = process.env.UI_API_BASE_URL;
const dockerfile = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
const kernelVersion = dockerfile.match(/^ARG MIHOMO_VERSION=(v\d+\.\d+\.\d+)$/m)?.[1];

// 重试超过 1 次说明 Streamlit 出现时序抖动；只记录告警不让测试失败，避免 toPass 掩盖真实回归。
function warnIfRetried(label, attempts) {
  if (attempts > 1) {
    test.info().annotations.push({ type: 'warning', description: `${label} 重试了 ${attempts} 次` });
  }
}

// 切换工作区 tab：Streamlit 在 rerun 期间可能丢弃点击或把 tab 状态回退，
// 因此重复点击直到 aria-selected 为 true，再等 rerun 结束并确认选中态稳定。
async function openWorkspaceTab(page, name) {
  const tab = page.getByRole('tab', { name, exact: true });
  const running = page.locator('[data-testid="stStatusWidget"]');
  let attempts = 0;
  await expect(async () => {
    attempts += 1;
    await expect(running).toHaveCount(0, { timeout: 5_000 });
    if ((await tab.getAttribute('aria-selected')) !== 'true') {
      await tab.click();
    }
    await expect(tab).toHaveAttribute('aria-selected', 'true', { timeout: 5_000 });
    await expect(running).toHaveCount(0, { timeout: 10_000 });
    await expect(tab).toHaveAttribute('aria-selected', 'true', { timeout: 1_000 });
  }).toPass({ timeout: 60_000 });
  warnIfRetried(`切换 tab「${name}」`, attempts);
}

test('节点工作流和响应式契约保持可用', async ({ page }) => {
  test.setTimeout(360_000);
  const username = `ui-${Date.now()}`;
  expect(kernelVersion, 'Dockerfile 必须固定正式版内核').toBeTruthy();
  await page.goto(`${baseURL}/?auth=register`);
  for (const text of [
    'Shadowsocks',
    'VMess',
    'VLESS',
    'Trojan',
    'AnyTLS',
    'Hysteria2',
    'TUIC',
    `Mihomo Meta ${kernelVersion}`,
    'OpenClash',
    'Nikki',
    'Clash Verge Rev',
    'FlClash',
  ]) {
    await expect(page.getByText(text, { exact: false }).first()).toBeVisible();
  }
  await expect(page.getByText(/注册后账号处于待配置状态/)).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  let widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBe(widths.client);
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.getByRole('textbox', { name: '用户名' }).fill(username);
  await page.getByRole('textbox', { name: '密码', exact: true }).fill('Browser-test-2026!');
  await page.getByRole('textbox', { name: '确认密码' }).fill('Browser-test-2026!');
  if (apiBaseURL) {
    const csrfToken = await page.locator('form.auth-form[action="/sub/auth/register"] input[name="csrf_token"]').inputValue();
    const registerResponse = await page.request.post(`${apiBaseURL}/sub/auth/register`, {
      form: {
        username,
        password: 'Browser-test-2026!',
        password_confirm: 'Browser-test-2026!',
        csrf_token: csrfToken,
      },
      headers: { Origin: baseURL },
      maxRedirects: 0,
    });
    expect(registerResponse.status()).toBe(303);
    expect(registerResponse.headers().location).toBe('/');
    await page.goto(baseURL);
  } else {
    await page.getByRole('button', { name: '注册并进入控制台' }).click();
  }
  await expect(page.getByRole('heading', { name: '配置工作台' })).toBeVisible();

  await openWorkspaceTab(page, '导入节点');
  await expect(page.getByText('来源名称')).toHaveCount(0);
  await expect(page.getByText(/导入来源（/)).toHaveCount(0);
  const yamlInput = page.locator('textarea').first();
  await expect(yamlInput).toBeVisible({ timeout: 45_000 });
  const importYaml =
    '[{name: Alpha, type: ss, server: 1.1.1.1, port: 1001, cipher: aes-128-gcm, password: test-a},' +
    '{name: Beta, type: ss, server: 2.2.2.2, port: 1002, cipher: aes-128-gcm, password: test-b},' +
    '{name: Gamma, type: ss, server: 3.3.3.3, port: 1003, cipher: aes-128-gcm, password: test-c}]';
  // 等 rerun 空闲后再填值并失焦提交；若 rerun 把 textarea 重置回默认示例，则重试填写，直到值被 Streamlit 接受。
  let fillAttempts = 0;
  await expect(async () => {
    fillAttempts += 1;
    await expect(page.locator('[data-testid="stStatusWidget"]')).toHaveCount(0, { timeout: 10_000 });
    await yamlInput.fill(importYaml);
    // 记录性检查（不断言）：fill 后立即的值，用于区分“偶发时序”与“每次被 rerun 重置”。
    const valueAfterFill = await yamlInput.inputValue();
    if (valueAfterFill !== importYaml) {
      test.info().annotations.push({ type: 'warning', description: `YAML 第 ${fillAttempts} 次 fill 后值未保持` });
    }
    await yamlInput.blur();
    await expect(page.locator('[data-testid="stStatusWidget"]')).toHaveCount(0, { timeout: 10_000 });
    await expect(yamlInput).toHaveValue(importYaml, { timeout: 2_000 });
  }).toPass({ timeout: 60_000 });
  warnIfRetried('YAML 填写', fillAttempts);
  await page.getByRole('button', { name: '解析并加入草稿' }).click();
  await expect(page.getByText('已加入草稿：3 个新节点。')).toBeVisible({ timeout: 30_000 });

  await openWorkspaceTab(page, '节点管理');
  const components = page.locator('[data-testid="stCustomComponentV1"]');
  await expect(components).toHaveCount(3, { timeout: 30_000 });
  const firstHandle = components.nth(0).contentFrame().getByRole('button');
  const lastHandle = components.nth(2).contentFrame().getByRole('button');
  await expect(firstHandle).toHaveAccessibleName(/拖动 Alpha 排序/);
  await expect(lastHandle).toHaveAccessibleName(/拖动 Gamma 排序/);
  await expect(page.locator('[data-testid="stStatusWidget"]')).toHaveCount(0, { timeout: 10_000 });
  await firstHandle.dragTo(lastHandle);
  await expect(page.locator('.node-card-summary strong')).toHaveText(['Beta', 'Gamma', 'Alpha']);

  await page.getByRole('button', { name: '编辑' }).first().click();
  const editor = page.getByRole('textbox', { name: '节点配置 YAML' });
  await expect(editor).toBeVisible();
  await expect(editor).not.toHaveValue(/_source_name|_source_id/);

  // Invalid raw edits must fail in the shared importer before Streamlit can
  // replace the in-memory node or persist a contaminated draft.
  for (const invalidPort of ['true', 'false', '443.0', '443.5']) {
    await editor.fill(`- name: Beta\n  type: ss\n  server: 2.2.2.2\n  port: ${invalidPort}\n  cipher: aes-128-gcm\n  password: test-b\n`);
    await page.getByRole('button', { name: '保存修改' }).click();
    const editError = page.getByRole('alert').last();
    await expect(editError).toBeVisible({ timeout: 30_000 });
    await expect(editError).toContainText('YAML 解析错误');
    await expect(editError).toContainText('端口');
    await expect(page.locator('.node-card-summary').filter({ hasText: 'Beta' })).toContainText('2.2.2.2:1002');
    await expect(editor).toBeVisible();
  }
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page.getByRole('heading', { name: '配置工作台' })).toBeVisible({ timeout: 45_000 });
  await openWorkspaceTab(page, '节点管理');
  await expect(page.locator('[data-testid="stCustomComponentV1"]')).toHaveCount(3, { timeout: 30_000 });
  await expect(page.locator('.node-card-summary').filter({ hasText: 'Beta' })).toContainText('2.2.2.2:1002');

  // 编辑第二个节点时先移除其前一行，编辑内容和保存目标都应跟着同一节点移动。
  await page.getByRole('button', { name: '编辑', exact: true }).nth(1).click();
  await expect(editor).toHaveValue(/name: Gamma/);
  const renamed = (await editor.inputValue()).replace('name: Gamma', 'name: Gamma-Edited');
  await editor.fill(renamed);
  await editor.blur();
  await expect(page.locator('[data-testid="stStatusWidget"]')).toHaveCount(0, { timeout: 10_000 });
  await page.getByRole('button', { name: '移除', exact: true }).first().click();
  await expect(page.locator('.node-card-summary strong')).toHaveText(['Gamma', 'Alpha']);
  await expect(page.locator('.node-inline-editor-title')).toContainText('Gamma');
  await expect(editor).toHaveValue(renamed);
  await page.getByRole('button', { name: '保存修改' }).click();
  await expect(page.locator('.node-card-summary strong')).toHaveText(['Gamma-Edited', 'Alpha']);
  await expect(page.locator('[data-testid="stStatusWidget"]')).toHaveCount(0, { timeout: 10_000 });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await openWorkspaceTab(page, '节点管理');
  await expect(page.locator('.node-card-summary strong')).toHaveText(['Gamma-Edited', 'Alpha']);

  // Exercise the real Streamlit manual form: the checkbox must reach the
  // shared builder so the generated YAML contains the selected dialer-proxy.
  await openWorkspaceTab(page, '导入节点');
  const manualModeRadio = page.getByRole('radio', { name: '手动添加' });
  await manualModeRadio.check({ force: true });
  await expect(manualModeRadio).toBeChecked();
  await expect(page.getByRole('textbox', { name: '节点名称' })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('textbox', { name: '节点名称' }).fill('Chain-Node');
  await page.getByRole('textbox', { name: '服务器地址' }).fill('chain.example.com');
  await page.getByRole('spinbutton', { name: '端口' }).fill('9443');
  await page.getByRole('textbox', { name: '密码', exact: true }).fill('chain-password');
  const dialerCheckbox = page.getByRole('checkbox', { name: '使用链式代理 (dialer-proxy)' });
  await dialerCheckbox.click({ force: true });
  await expect(page.getByRole('checkbox', { name: '使用链式代理 (dialer-proxy)' })).toBeChecked();
  const dialerSelect = page.getByRole('combobox', { name: '选择前置代理节点' });
  await expect(dialerSelect).toBeVisible({ timeout: 30_000 });
  await dialerSelect.click();
  await page.getByRole('option', { name: 'Alpha', exact: true }).click();
  const manualYaml = page.getByRole('textbox', { name: '当前节点 YAML（可手动编辑）' });
  await expect(manualYaml).toHaveValue(/dialer-proxy:\s*Alpha/);
  await page.getByRole('button', { name: '校验并添加节点' }).click();
  await expect(page.getByText("节点 'Chain-Node' 已添加。", { exact: true })).toBeVisible({ timeout: 30_000 });

  await openWorkspaceTab(page, '分流规则');
  for (const title of ['内置规则集目标', '单条规则（0）', '添加新规则集']) {
    const details = page.locator('details').filter({ hasText: title }).first();
    await expect(details).toBeVisible({ timeout: 30_000 });
    expect(await details.evaluate((element) => element.open)).toBe(false);
  }

  await openWorkspaceTab(page, '生成与检查');
  await page.getByRole('button', { name: '检查草稿' }).click();
  const validationDisabled = /^(0|false|no|off)$/i.test(process.env.MIHOMO_VALIDATE_ENABLED || '');
  const expectedNotice = validationDisabled
    ? '草稿已通过结构检查，当前部署已跳过 mihomo 内核校验。'
    : '草稿已通过结构检查和 mihomo 内核校验，可以发布。';
  await expect(page.getByText(expectedNotice)).toBeVisible({ timeout: 45_000 });
  await expect(page.getByRole('tabpanel', { name: '生成与检查' }).getByText('发布差异')).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  widths = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(widths.scroll).toBe(widths.client);
});
