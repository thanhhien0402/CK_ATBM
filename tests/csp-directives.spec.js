
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Đánh giá riêng tác dụng của các chỉ thị CSP', async ({ browser }) => {
    const cases = [
        {
            name: 'base-uri-unrestricted',
            policy: "default-src 'self'; script-src 'nonce-lab123'",
            target: 'base-uri'
        },
        {
            name: 'base-uri-none',
            policy: "default-src 'self'; script-src 'nonce-lab123'; base-uri 'none'",
            target: 'base-uri'
        },
        {
            name: 'form-action-unrestricted',
            policy: "default-src 'self'; script-src 'nonce-lab123'",
            target: 'form-action'
        },
        {
            name: 'form-action-self',
            policy: "default-src 'self'; script-src 'nonce-lab123'; form-action 'self'",
            target: 'form-action'
        },
        {
            name: 'object-src-data',
            policy: "default-src 'self'; script-src 'nonce-lab123'; frame-src data:; object-src data:",
            target: 'object-src'
        },
        {
            name: 'object-src-none',
            policy: "default-src 'self'; script-src 'nonce-lab123'; frame-src data:; object-src 'none'",
            target: 'object-src'
        }
    ];

    const results = [];

    for (const config of cases) {
        const context = await browser.newContext();
        const page = await context.newPage();
        const violations = [];

        await context.route('https://example.org/**', async route => {
            await route.fulfill({
                status: 200,
                contentType: 'text/html; charset=utf-8',
                body: '<!DOCTYPE html><html><body>Local test destination</body></html>'
            });
        });

        await page.addInitScript(() => {
            window.__cspObservedViolations = [];

            document.addEventListener('securitypolicyviolation', event => {
                window.__cspObservedViolations.push({
                    directive: event.effectiveDirective,
                    blockedURI: event.blockedURI,
                    disposition: event.disposition
                });
            });
        });

        page.on('console', message => {
            const messageText = message.text();

            if (messageText.toLowerCase().includes('content security policy')) {
                violations.push({
                    source: 'console',
                    message: messageText
                });
            }
        });

        await page.route('http://csp-lab.local/**', async route => {
            await route.fulfill({
                status: 200,
                contentType: 'text/html; charset=utf-8',
                headers: {
                    'Content-Security-Policy': config.policy
                },
                body: `
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <meta charset="utf-8">
                        <base href="https://example.org/base/">
                    </head>
                    <body>
                        <h1>CSP Directive Test</h1>

                        <form
                            id="testForm"
                            action="https://example.org/submit"
                            method="get"
                            target="_blank">
                            <button id="submitButton" type="submit">
                                Submit
                            </button>
                        </form>

                        <object
                            id="testObject"
                            data="data:text/html,OBJECT_TEST"
                            type="text/html"
                            width="100"
                            height="50">
                        </object>
                    </body>
                    </html>
                `
            });
        });

        try {
            await page.goto('http://csp-lab.local/');
            await page.waitForTimeout(300);

            const initialState = await page.evaluate(() => ({
                baseURI: document.baseURI,
                violations: window.__cspObservedViolations ?? []
            }));

            if (config.target === 'form-action') {
                await page.locator('#submitButton').click();
                await page.waitForTimeout(700);
            }

            const observed = await page.evaluate(() => ({
                pageUrl: location.href,
                baseURI: document.baseURI,
                violations: window.__cspObservedViolations ?? [],
                objectPresent: Boolean(document.querySelector('#testObject'))
            }));

            results.push({
                case: config.name,
                targetDirective: config.target,
                policy: config.policy,
                initialBaseURI: initialState.baseURI,
                finalBaseURI: observed.baseURI,
                finalPageUrl: observed.pageUrl,
                objectElementPresent: observed.objectPresent,
                violations: observed.violations,
                targetDirectiveViolations: observed.violations.filter(
                    item => item.directive === config.target
                ).length,
                consoleCspMessages: violations
            });
        } catch (error) {
            results.push({
                case: config.name,
                targetDirective: config.target,
                policy: config.policy,
                error: error.message,
                consoleCspMessages: violations
            });
        } finally {
            await context.close();
        }
    }

    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'csp-directives.json'),
        JSON.stringify({
            testedAt: new Date().toISOString(),
            environment: 'Isolated local CSP test page',
            results
        }, null, 2),
        'utf8'
    );

    console.log(
        'CSP_DIRECTIVE_RESULTS:',
        JSON.stringify(results, null, 2)
    );

    expect(results).toHaveLength(6);
    expect(results.every(item => !item.error)).toBeTruthy();
});
