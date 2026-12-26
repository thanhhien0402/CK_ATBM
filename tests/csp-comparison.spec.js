
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('So sánh bốn cấu hình CSP qua ba lần chạy', async ({ browser }) => {
    const configurations = [
        {
            name: 'A_no_csp',
            csp: null
        },
        {
            name: 'B_unsafe_inline',
            csp: "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'"
        },
        {
            name: 'C_nonce',
            csp: "default-src 'self'; script-src 'self' 'nonce-lab123'; object-src 'none'; base-uri 'self'"
        },
        {
            name: 'D_strict_csp',
            csp: "default-src 'self'; script-src 'self' 'nonce-lab123'; object-src 'none'; base-uri 'none'; form-action 'self'"
        }
    ];

    const results = [];

    for (const config of configurations) {
        for (let run = 1; run <= 3; run++) {
            const context = await browser.newContext();
            const page = await context.newPage();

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

                            <script nonce="lab123">
                                window.labResults = {
                                    allowedScriptRan: false,
                                    inlineScriptRan: false,
                                    violations: []
                                };

                                document.addEventListener(
                                    'securitypolicyviolation',
                                    event => {
                                        window.labResults.violations.push({
                                            directive: event.effectiveDirective,
                                            blockedURI: event.blockedURI,
                                            disposition: event.disposition
                                        });
                                    }
                                );
                            </script>

                            <script nonce="lab123">
                                window.labResults.allowedScriptRan = true;
                            </script>

                            <script>
                                window.labResults.inlineScriptRan = true;
                            </script>
                        </head>
                        <body>
                            <h1>CSP Test Lab</h1>
                            <form action="/submit" method="get">
                                <button type="submit">Submit test form</button>
                            </form>
                        </body>
                        </html>
                    `
                });
            });

            await page.goto('http://csp-lab.local/');
            await page.waitForTimeout(200);

            const observed = await page.evaluate(() => ({
                allowedScriptRan: window.labResults.allowedScriptRan,
                inlineScriptRan: window.labResults.inlineScriptRan,
                violations: window.labResults.violations
            }));

            results.push({
                configuration: config.name,
                run,
                csp: config.csp,
                allowedScriptRan: observed.allowedScriptRan,
                inlineScriptRan: observed.inlineScriptRan,
                blockedInlineScript: !observed.inlineScriptRan,
                violationCount: observed.violations.length,
                violations: observed.violations
            });

            await context.close();
        }
    }

    const summary = configurations.map(config => {
        const rows = results.filter(
            item => item.configuration === config.name
        );

        return {
            configuration: config.name,
            totalRuns: rows.length,
            allowedScriptSuccesses: rows.filter(
                item => item.allowedScriptRan
            ).length,
            inlineScriptSuccesses: rows.filter(
                item => item.inlineScriptRan
            ).length,
            blockedInlineScriptRuns: rows.filter(
                item => item.blockedInlineScript
            ).length,
            totalCspViolations: rows.reduce(
                (sum, item) => sum + item.violationCount,
                0
            )
        };
    });

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'csp-repeated-runs.json'),
        JSON.stringify({
            testedAt: new Date().toISOString(),
            environment: 'Isolated local CSP test page',
            repetitionsPerConfiguration: 3,
            results,
            summary
        }, null, 2),
        'utf8'
    );

    console.log('CSP_REPEATED_SUMMARY:', JSON.stringify(summary, null, 2));

    expect(results).toHaveLength(12);

    for (const config of configurations) {
        const rows = results.filter(
            item => item.configuration === config.name
        );

        expect(rows).toHaveLength(3);
        expect(rows.every(item => item.allowedScriptRan)).toBe(true);
    }

    for (const item of results.filter(
        result => ['C_nonce', 'D_strict_csp'].includes(result.configuration)
    )) {
        expect(item.inlineScriptRan).toBe(false);
    }
});
