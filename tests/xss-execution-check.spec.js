
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Kiểm tra JavaScript có thực thi từ đầu vào tìm kiếm không', async ({ page }) => {
    const testValue =
        'CSP_EXECUTION_TEST_<img src=x onerror="window.__xssTestExecuted=true">';

    const pageErrors = [];
    const dialogs = [];

    await page.addInitScript(() => {
        window.__xssTestExecuted = false;
        window.__cspViolations = [];

        document.addEventListener('securitypolicyviolation', event => {
            window.__cspViolations.push({
                directive: event.effectiveDirective,
                blockedURI: event.blockedURI,
                disposition: event.disposition
            });
        });
    });

    page.on('pageerror', error => {
        pageErrors.push(error.message);
    });

    page.on('dialog', async dialog => {
        dialogs.push({
            type: dialog.type(),
            message: dialog.message()
        });
        await dialog.dismiss();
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

        const images = searchValue
            ? [...searchValue.querySelectorAll('img')]
            : [];

        return {
            pageUrl: location.href,
            searchValueText: searchValue?.textContent ?? null,
            searchValueHTML: searchValue?.innerHTML ?? null,
            imageElements: images.map(image => ({
                outerHTML: image.outerHTML,
                hasOnerrorAttribute: image.hasAttribute('onerror'),
                imageComplete: image.complete,
                naturalWidth: image.naturalWidth
            })),
            javascriptExecuted: window.__xssTestExecuted === true,
            cspViolations: window.__cspViolations ?? []
        };
    });

    const report = {
        testedAt: new Date().toISOString(),
        testType: 'Benign JavaScript execution check',
        result,
        pageErrors,
        dialogs
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'xss-execution-check.json'),
        JSON.stringify(report, null, 2),
        'utf8'
    );

    console.log(
        'XSS_EXECUTION_RESULTS:',
        JSON.stringify(report, null, 2)
    );

    expect(result.pageUrl).toContain('/#/search');
});
