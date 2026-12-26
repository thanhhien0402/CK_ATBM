
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Đánh giá CSP Report-Only với đầu vào tìm kiếm', async ({ page }) => {
    const testValue =
        'CSP_REPORT_TEST_<img src=x onerror="window.__xssReportTest=true">';

    const policy =
        "default-src 'self'; " +
        "script-src 'self'; " +
        "object-src 'none'; " +
        "base-uri 'none'; " +
        "form-action 'self'";

    const violations = [];
    const pageErrors = [];

    await page.addInitScript(() => {
        window.__xssReportTest = false;
        window.__observedCspViolations = [];

        document.addEventListener('securitypolicyviolation', event => {
            const item = {
                directive: event.effectiveDirective,
                blockedURI: event.blockedURI,
                disposition: event.disposition
            };

            window.__observedCspViolations.push(item);
        });
    });

    page.on('pageerror', error => {
        pageErrors.push(error.message);
    });

    // Thêm CSP Report-Only vào phản hồi HTML chính,
    // không sửa mã nguồn hoặc cấu hình máy chủ Juice Shop.
    await page.route('http://localhost:3000/', async route => {
        const response = await route.fetch();
        const headers = {
            ...response.headers(),
            'content-security-policy-report-only': policy
        };

        await route.fulfill({
            response,
            headers
        });
    });

    await page.goto('/#/search');

    const searchInput = page.locator(
        'input[type="text"], input[type="search"]'
    ).first();

    await expect(searchInput).toBeVisible({ timeout: 15000 });

    await searchInput.fill(testValue);
    await searchInput.press('Enter');
    await page.waitForTimeout(1500);

    const result = await page.evaluate(() => ({
        pageUrl: location.href,
        javascriptExecuted: window.__xssReportTest === true,
        violations: window.__observedCspViolations ?? []
    }));

    violations.push(...result.violations);

    const report = {
        testedAt: new Date().toISOString(),
        testType: 'CSP Report-Only on local Juice Shop',
        policy,
        result,
        pageErrors
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'xss-csp-report-only.json'),
        JSON.stringify(report, null, 2),
        'utf8'
    );

    console.log('XSS_CSP_REPORT_ONLY:', JSON.stringify(report, null, 2));

    expect(result.pageUrl).toContain('/#/search');
});
