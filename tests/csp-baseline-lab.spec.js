
const { test, expect } = require('@playwright/test');

test('So sánh hành vi script với CSP và không có CSP', async ({ browser }) => {
    const results = [];

    // Hai cấu hình để so sánh trong môi trường thử nghiệm cô lập.
    const configurations = [
        {
            name: 'no-csp',
            csp: null
        },
        {
            name: 'csp-nonce',
            csp: "default-src 'self'; script-src 'nonce-lab123'"
        }
    ];

    for (const config of configurations) {
        const context = await browser.newContext();
        const page = await context.newPage();

        const nonce = 'lab123';
        const headers = {};

        if (config.csp) {
            headers['Content-Security-Policy'] = config.csp;
        }

        await page.route('http://csp-lab.local/**', async route => {
            await route.fulfill({
                status: 200,
                contentType: 'text/html; charset=utf-8',
                headers,
                body: `
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <meta charset="utf-8">
                        <script nonce="${nonce}">
                            window.labResults = {
                                allowedScriptRan: false,
                                blockedScriptRan: false,
                                violations: []
                            };

                            document.addEventListener(
                                'securitypolicyviolation',
                                event => {
                                    window.labResults.violations.push({
                                        directive: event.effectiveDirective,
                                        blockedURI: event.blockedURI
                                    });
                                }
                            );

                            window.labResults.allowedScriptRan = true;
                        </script>
                    </head>
                    <body>
                        <script>
                            window.labResults.blockedScriptRan = true;
                        </script>
                    </body>
                    </html>
                `
            });
        });

        await page.goto('http://csp-lab.local/');
        await page.waitForTimeout(200);

        const observed = await page.evaluate(() => window.labResults);

        results.push({
            configuration: config.name,
            csp: config.csp,
            ...observed
        });

        await context.close();
    }

    console.log('CSP_BASELINE_LAB:', JSON.stringify(results, null, 2));

    expect(results[0].allowedScriptRan).toBe(true);
    expect(results[0].blockedScriptRan).toBe(true);

    expect(results[1].allowedScriptRan).toBe(true);
    expect(results[1].blockedScriptRan).toBe(false);
});

