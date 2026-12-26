
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Khảo sát giao diện OWASP Juice Shop', async ({ page }) => {
    const consoleErrors = [];

    page.on('pageerror', error => {
        consoleErrors.push(error.message);
    });

    const response = await page.goto('/', {
        waitUntil: 'domcontentloaded'
    });

    expect(response).not.toBeNull();
    expect(response.status()).toBeLessThan(500);

    // Chờ giao diện SPA hiển thị.
    await page.waitForTimeout(2000);

    const pageInfo = await page.evaluate(() => {
        const getText = element =>
            (element.innerText || element.textContent || '')
                .trim()
                .slice(0, 120);

        return {
            title: document.title,
            url: location.href,

            inputs: Array.from(
                document.querySelectorAll('input, textarea, select')
            ).filter(el => el.getClientRects().length > 0)
                .map(el => ({
                    tag: el.tagName,
                    type: el.type || '',
                    placeholder: el.placeholder || '',
                    ariaLabel: el.getAttribute('aria-label') || '',
                    name: el.name || ''
                })),

            buttons: Array.from(
                document.querySelectorAll('button')
            ).filter(el => el.getClientRects().length > 0)
                .map(el => getText(el))
                .filter(Boolean)
                .slice(0, 40),

            links: Array.from(
                document.querySelectorAll('a[href]')
            ).filter(el => el.getClientRects().length > 0)
                .map(el => ({
                    text: getText(el),
                    href: el.getAttribute('href')
                }))
                .slice(0, 40)
        };
    });

    const result = {
        collectedAt: new Date().toISOString(),
        status: response.status(),
        ...pageInfo,
        consoleErrors
    };

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'exploration.json'),
        JSON.stringify(result, null, 2),
        'utf8'
    );

    console.log(
        'JUICE_SHOP_EXPLORATION:',
        JSON.stringify(result, null, 2)
    );
});
