
import json

with open(
    "datasets/reports/osv_vulnerability_report.json",
    "r",
    encoding="utf-8"
) as file:
    report = json.load(file)

print("Report type:", type(report))

if isinstance(report, dict):
    print("\nReport keys:", report.keys())

    for key, value in report.items():
        print(f"\nKey: {key}")
        print("Value type:", type(value))

        if isinstance(value, list) and value:
            print("First record:", value[0])
        elif isinstance(value, dict):
            print("Contents:", value)

elif isinstance(report, list):
    print("\nFirst record:", report[0] if report else "Empty report")
