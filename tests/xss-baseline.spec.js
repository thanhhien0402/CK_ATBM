
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Kiểm tra cách Juice Shop xử lý đầu vào tìm kiếm', async ({ page }) => {
    const testValue = 'XSS_BASELINE_MARKER';

    const executedDialogs = [];
    const pageErrors = [];

    // Ghi nhận nếu trình duyệt xuất hiện hộp thoại JavaScript.
    page.on('dialog', async dialog => {
        executedDialogs.push({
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

    const result = await page.evaluate(marker => {
        const input = document.querySelector(
            'input[type="text"], input[type="search"]'
        );

        const elements = [...document.querySelectorAll('body *')];

        const matchingElements = elements
            .filter(element => element.children.length === 0)
            .filter(element => element.textContent.includes(marker))
            .slice(0, 10)
            .map(element => ({
                tagName: element.tagName,
                textContent: element.textContent,
                outerHTML: element.outerHTML
            }));

        return {
            pageUrl: location.href,
            documentTitle: document.title,
            inputValue: input ? input.value : null,
            markerFoundInDOM: document.body.innerText.includes(marker),
            matchingElements
        };
    }, testValue);

    const report = {
        testedAt: new Date().toISOString(),
        testType: 'Benign search input baseline',
        result,
        executedDialogs,
        pageErrors
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'xss-baseline.json'),
        JSON.stringify(report, null, 2),
        'utf8'
    );

    console.log('XSS_BASELINE_RESULTS:', JSON.stringify(report, null, 2));

    expect(result.pageUrl).toContain('/#/search');
});
