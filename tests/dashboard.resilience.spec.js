const { test, expect } = require('@playwright/test');

 test('mobile menu works and dashboard remains interactive when APIs fail', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route('**/api/**', route => route.abort());

  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('http://127.0.0.1:5000', { waitUntil: 'domcontentloaded' });

  await expect(page.locator('#mobileMenu')).toBeVisible();
  await page.locator('#mobileMenu').click();
  await expect(page.locator('#sidebar')).toHaveClass(/open/);
  await page.locator('.nav-item[data-view="scan"]').click();
  await expect(page.locator('#sidebar')).not.toHaveClass(/open/);
  await expect(page.locator('#view-scan')).toHaveClass(/active/);

  await page.locator('.sample-btn[data-sample="urgent"]').click();
  await page.locator('#scanBtn').click();
  await expect(page.locator('#scanResult')).toContainText('Analysis unavailable');
  await expect(page.locator('#scanBtn')).toBeEnabled();

  await page.locator('#mobileMenu').click();
  await page.locator('.nav-item[data-view="overview"]').click();
  await expect(page.locator('#view-overview')).toHaveClass(/active/);

  expect(errors).toEqual([]);
});
