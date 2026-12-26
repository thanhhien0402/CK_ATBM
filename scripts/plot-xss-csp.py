
import json
import csv
from pathlib import Path

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

with open(RESULTS / "xss-csp-summary.csv", "r", encoding="utf-8-sig") as file:
    rows = list(csv.DictReader(file))

labels = []
execution_values = []

for row in rows:
    labels.append(row["configuration"])
    value = row["javascriptExecuted"].strip().lower()

    if value == "true":
        execution_values.append(1)
    elif value == "false":
        execution_values.append(0)
    else:
        execution_values.append(None)

# Biểu đồ 1: Trạng thái thực thi JavaScript
valid = [
    (label, value)
    for label, value in zip(labels, execution_values)
    if value is not None
]

plt.figure(figsize=(9, 5))
bars = plt.bar(
    [item[0] for item in valid],
    [item[1] for item in valid]
)

plt.yticks([0, 1], ["Không thực thi", "Có thực thi"])
plt.ylim(0, 1.25)
plt.ylabel("Trạng thái thực thi JavaScript")
plt.title("So sánh thực thi JavaScript theo cấu hình CSP")

for bar, (_, value) in zip(bars, valid):
    text = "Có" if value == 1 else "Không"
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        bar.get_height() + 0.03,
        text,
        ha="center"
    )

plt.tight_layout()
plt.savefig(
    RESULTS / "xss-csp-execution-comparison.png",
    dpi=300,
    bbox_inches="tight"
)
plt.close()

# Biểu đồ 2: Số sự kiện vi phạm CSP được ghi nhận
violation_rows = [
    row for row in rows
    if row["configuration"] != "Không CSP"
]

violation_labels = [
    row["configuration"] for row in violation_rows
]
violation_counts = [
    int(row["violationCount"]) for row in violation_rows
]

plt.figure(figsize=(8, 5))
bars = plt.bar(violation_labels, violation_counts)
plt.ylabel("Số sự kiện vi phạm được ghi nhận")
plt.title("Sự kiện vi phạm trong các cấu hình CSP")

for bar, count in zip(bars, violation_counts):
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        bar.get_height() + 0.5,
        str(count),
        ha="center"
    )

plt.tight_layout()
plt.savefig(
    RESULTS / "xss-csp-violation-comparison.png",
    dpi=300,
    bbox_inches="tight"
)
plt.close()

print("Đã tạo 2 biểu đồ:")
print(RESULTS / "xss-csp-execution-comparison.png")
print(RESULTS / "xss-csp-violation-comparison.png")
