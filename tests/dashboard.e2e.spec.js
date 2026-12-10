const { test, expect } = require('@playwright/test');

const baseURL = 'http://127.0.0.1:5000';

test('every dashboard navigation and control responds', async ({ page }) => {
  const consoleErrors = [];
  page.on('console', message => {
    if (message.type() === 'error') consoleErrors.push(message.text());
  });
  page.on('pageerror', error => consoleErrors.push(error.message));

  await page.goto(baseURL, { waitUntil: 'networkidle' });
  await expect(page.locator('#view-overview')).toHaveClass(/active/);
  await expect(page.locator('#overviewMetrics')).not.toContainText('skeleton');

  await page.getByRole('button', { name: 'New scan' }).click();
  await expect(page.locator('#view-scan')).toHaveClass(/active/);
  await expect(page.locator('#breadcrumbTitle')).toHaveText('Threat Scan');

  await page.getByRole('button', { name: 'Bank alert' }).click();
  await expect(page.locator('#message')).not.toHaveValue('');
  await page.getByRole('button', { name: 'Hinglish scam' }).click();
  await expect(page.locator('#message')).toContainText('');
  await page.getByRole('button', { name: 'Safe message' }).click();
  await expect(page.locator('#message')).not.toHaveValue('');

  await page.getByRole('button', { name: 'Run analysis' }).click();
  await expect(page.locator('#scanResult')).not.toContainText('Ready for analysis');
  await expect(page.locator('.result-hero')).toBeVisible({ timeout: 15000 });

  for (const name of ['Indicators', 'LIME', 'SHAP', 'Threat Intel']) {
    await page.getByRole('button', { name, exact: true }).click();
    await expect(page.getByRole('button', { name, exact: true })).toHaveClass(/active/);
  }

  await page.locator('.nav-item[data-view="bulk"]').click();
  await expect(page.locator('#view-bulk')).toHaveClass(/active/);
  await page.locator('#csvFile').setInputFiles('test_messages.csv');
  await expect(page.locator('#bulkTitle')).not.toHaveText('Awaiting upload', { timeout: 30000 });

  await page.locator('.nav-item[data-view="history"]').click();
  await expect(page.locator('#view-history')).toHaveClass(/active/);
  await page.locator('#historySearch').fill('bank');
  await page.locator('#riskFilter').selectOption('all');

  await page.locator('.nav-item[data-view="models"]').click();
  await expect(page.locator('#view-models')).toHaveClass(/active/);
  await expect(page.locator('#modelMetrics')).not.toContainText('Loading');

  await page.locator('.nav-item[data-view="feedback"]').click();
  await expect(page.locator('#view-feedback')).toHaveClass(/active/);

  await page.locator('.nav-item[data-view="monitoring"]').click();
  await expect(page.locator('#view-monitoring')).toHaveClass(/active/);
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.locator('#monitoringMetrics')).not.toContainText('skeleton');

  await page.locator('.nav-item[data-view="overview"]').click();
  await expect(page.locator('#view-overview')).toHaveClass(/active/);
  await page.getByTitle('Refresh dashboard').click();

  expect(consoleErrors, `Browser console errors: ${consoleErrors.join(' | ')}`).toEqual([]);
});
