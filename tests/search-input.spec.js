
const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test('Khảo sát cách xử lý ký tự đặc biệt trong tìm kiếm', async ({ page }) => {
    const testValue = 'CSP_TEST_<b>MARK</b>';

    // 1. Mở trang tìm kiếm
    await page.goto('http://localhost:3000/#/search');
    await page.waitForTimeout(1000);

    // 2. Tìm ô nhập liệu đang hiển thị
    const input = page.locator('input:visible').first();
    await expect(input).toBeVisible();

    // 3. Nhập chuỗi kiểm thử và thực hiện tìm kiếm
    await input.fill(testValue);
    await input.press('Enter');
    await page.waitForTimeout(1000);

    // 4. Thu thập thông tin từ DOM
    const result = await page.evaluate(() => {
        const visibleText = document.body.innerText;

        // Tìm phần tử <b> có nội dung chính xác là MARK
        const markedElements = Array.from(
            document.querySelectorAll('b')
        ).filter(element => element.innerText.trim() === 'MARK');

        // Ghi nhận chi tiết phần tử <b> và phần tử cha
        const markedElementDetails = markedElements.map(element => ({
            text: element.innerText,
            outerHTML: element.outerHTML,
            parentText: element.parentElement?.innerText ?? '',
            parentTag: element.parentElement?.tagName ?? null,
            parentClass:
                typeof element.parentElement?.className === 'string'
                    ? element.parentElement.className
                    : ''
        }));

        // Lấy giá trị của ô nhập liệu đang hiển thị
        const visibleInput = Array.from(
            document.querySelectorAll('input')
        ).find(element => element.getClientRects().length > 0);

        return {
            url: location.href,
            inputValue: visibleInput?.value ?? null,
            bodyContainsLiteralMarkup: visibleText.includes(
                'CSP_TEST_<b>MARK</b>'
            ),
            bodyContainsMarkerText: visibleText.includes('MARK'),
            matchingBoldElementCount: markedElements.length,
            markedElementDetails
        };
    });

    // 5. Chuẩn bị kết quả kiểm thử
    const output = {
        testedAt: new Date().toISOString(),
        testValue,
        ...result
    };

    // 6. Lưu kết quả vào thư mục results
    fs.mkdirSync('results', { recursive: true });

    fs.writeFileSync(
        path.join('results', 'search-special-characters.json'),
        JSON.stringify(output, null, 2),
        'utf8'
    );

    // 7. In kết quả ra PowerShell
    console.log(
        'SEARCH_SPECIAL_CHARACTERS:',
        JSON.stringify(output, null, 2)
    );

    // 8. Kiểm tra trang ứng dụng vẫn được mở
    expect(result.url).toContain('#/');
});
