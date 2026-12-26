
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Kiểm tra cách Juice Shop xử lý ký tự HTML trong tìm kiếm', async ({ page }) => {
    const testValue = 'CSP_TEST_<b>MARK</b>';

    const dialogs = [];
    const pageErrors = [];

    page.on('dialog', async dialog => {
        dialogs.push({
            type: dialog.type(),
            message: dialog.message()
        });
        await dialog.dismiss();
    });

    page.on('pageerror', error => {
        pageErrors.push(error.message);
    });

    await page.goto('/#/search');

    const searchInput = page.locator(
        'input[type="text"], input[type="search"]'
    ).first();

    await expect(searchInput).toBeVisible({ timeout: 15000 });

    await searchInput.fill(testValue);
    await searchInput.press('Enter');
    await page.waitForTimeout(1500);

    const result = await page.evaluate(testValue => {
        const searchValue = document.querySelector('#searchValue');

        const boldElements = [...document.querySelectorAll('#searchValue b, #searchValue strong')];

        return {
            pageUrl: location.href,
            inputValue: document.querySelector(
                'input[type="text"], input[type="search"]'
            )?.value ?? null,
            searchValueText: searchValue?.textContent ?? null,
            searchValueHTML: searchValue?.innerHTML ?? null,
            boldElementsInsideSearchValue: boldElements.map(element => ({
                tagName: element.tagName,
                textContent: element.textContent,
                outerHTML: element.outerHTML
            })),
            rawInputAppearsAsText:
                searchValue?.textContent.includes(testValue) ?? false
        };
    }, testValue);

    const report = {
        testedAt: new Date().toISOString(),
        testType: 'HTML handling check',
        result,
        dialogs,
        pageErrors
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'xss-html-handling.json'),
        JSON.stringify(report, null, 2),
        'utf8'
    );

    console.log('XSS_HTML_HANDLING_RESULTS:', JSON.stringify(report, null, 2));

    expect(result.pageUrl).toContain('/#/search');
});
