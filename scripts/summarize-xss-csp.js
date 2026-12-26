
const fs = require('fs');
const path = require('path');

const inputFiles = [
    'xss-execution-check.json',
    'xss-csp-report-only.json',
    'xss-csp-enforce.json'
];

const outputDir = path.join(__dirname, '..', 'results');

function findValues(obj, targetKey, results = []) {
    if (obj === null || typeof obj !== 'object') {
        return results;
    }

    for (const [key, value] of Object.entries(obj)) {
        if (key === targetKey) {
            results.push(value);
        }

        if (value !== null && typeof value === 'object') {
            findValues(value, targetKey, results);
        }
    }

    return results;
}

const summary = [];

for (const file of inputFiles) {
    const filePath = path.join(outputDir, file);

    if (!fs.existsSync(filePath)) {
        console.warn(`Không tìm thấy: ${file}`);
        continue;
    }

    const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));

    const executed = findValues(data, 'javascriptExecuted');
    const violations = findValues(data, 'violations').flat();
    const dispositions = violations
        .map(item => item?.disposition)
        .filter(Boolean);

    let configuration;

    if (file === 'xss-execution-check.json') {
        configuration = 'Không CSP';
    } else if (file === 'xss-csp-report-only.json') {
        configuration = 'CSP Report-Only';
    } else {
        configuration = 'CSP Enforce';
    }

    summary.push({
        configuration,
        sourceFile: file,
        javascriptExecuted: executed.length
            ? executed.map(String).join('; ')
            : 'Không có dữ liệu',
        violationCount: violations.length,
        dispositions: [...new Set(dispositions)].join(', ') || 'Không có dữ liệu'
    });
}

console.table(summary);

const csvHeader = [
    'configuration',
    'sourceFile',
    'javascriptExecuted',
    'violationCount',
    'dispositions'
];

const csvRows = summary.map(row =>
    csvHeader.map(key => {
        const value = String(row[key] ?? '');
        return `"${value.replace(/"/g, '""')}"`;
    }).join(',')
);

const csv = '\uFEFF' + [
    csvHeader.join(','),
    ...csvRows
].join('\n');

fs.writeFileSync(
    path.join(outputDir, 'xss-csp-summary.csv'),
    csv,
    'utf8'
);

console.log('\nĐã tạo: results/xss-csp-summary.csv');
