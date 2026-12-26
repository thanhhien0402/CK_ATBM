
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Khảo sát các route chính của Juice Shop', async ({ page }) => {
    const routes = [
        '/',
        '/#/search',
        '/#/login',
        '/#/register',
        '/#/about'
    ];

    const results = [];

    for (const route of routes) {
        const response = await page.goto(
            `http://localhost:3000${route}`,
            { waitUntil: 'domcontentloaded' }
        );

        await page.waitForTimeout(1000);

        const info = await page.evaluate(() => ({
            title: document.title,
            url: location.href,
            heading: document.querySelector('h1, h2, h3')?.innerText?.trim() || '',
            inputs: Array.from(document.querySelectorAll('input'))
                .filter(el => el.getClientRects().length > 0)
                .map(el => ({
                    type: el.type,
                    placeholder: el.placeholder,
                    name: el.name,
                    ariaLabel: el.getAttribute('aria-label')
                })),
            forms: document.querySelectorAll('form').length
        }));

        results.push({
            requestedRoute: route,
            status: response?.status() ?? null,
            ...info
        });
    }

    fs.mkdirSync('results', { recursive: true });
    fs.writeFileSync(
        path.join('results', 'explored-routes.json'),
        JSON.stringify(results, null, 2),
        'utf8'
    );

    console.log('EXPLORED_ROUTES:', JSON.stringify(results, null, 2));

    expect(results.length).toBe(routes.length);
});
