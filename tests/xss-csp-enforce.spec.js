
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('So sánh thực thi JavaScript khi CSP được bật chế độ chặn', async ({ page }) => {
    const testValue =
        'CSP_ENFORCE_TEST_<img src=x onerror="window.__xssEnforceTest=true">';

    const policy = "script-src 'self'; script-src-attr 'none'";

    const pageErrors = [];

    await page.addInitScript(() => {
        window.__xssEnforceTest = false;
        window.__observedCspViolations = [];

        document.addEventListener('securitypolicyviolation', event => {
            window.__observedCspViolations.push({
                directive: event.effectiveDirective,
                blockedURI: event.blockedURI,
                disposition: event.disposition
            });
        });
    });

    page.on('pageerror', error => {
        pageErrors.push(error.message);
    });

    // Chỉ áp dụng CSP cho phản hồi HTML trong phiên kiểm thử này.
    // Không sửa cấu hình máy chủ Juice Shop.
    await page.route('http://localhost:3000/', async route => {
        const response = await route.fetch();

        await route.fulfill({
            response,
            headers: {
                ...response.headers(),
                'content-security-policy': policy
            }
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

    const result = await page.evaluate(() => {
        const searchValue = document.querySelector('#searchValue');

        return {
            pageUrl: location.href,
            javascriptExecuted: window.__xssEnforceTest === true,
            searchValueHTML: searchValue?.innerHTML ?? null,
            onerrorAttributePresent: Boolean(
                searchValue?.querySelector('img[onerror]')
            ),
            violations: window.__observedCspViolations ?? []
        };
    });

    const report = {
        testedAt: new Date().toISOString(),
        testType: 'CSP enforcement on local Juice Shop',
        policy,
        result,
        pageErrors
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'xss-csp-enforce.json'),
        JSON.stringify(report, null, 2),
        'utf8'
    );

    console.log('XSS_CSP_ENFORCE_RESULTS:', JSON.stringify(report, null, 2));

    expect(result.pageUrl).toContain('/#/search');
});
