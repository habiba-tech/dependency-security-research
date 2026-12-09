
import json
from src.dependency_security.osv_checker import check_package_vulnerabilities

DEPENDENCY_REPORT = "datasets/reports/dependency_report.json"
OUTPUT_REPORT = "datasets/reports/osv_vulnerability_report.json"


def main():
    with open(DEPENDENCY_REPORT, "r", encoding="utf-8") as file:
        report = json.load(file)

    dependencies = report["dependencies"]

    print("Checking", len(dependencies), "dependency entries...")

    results = check_package_vulnerabilities(dependencies)

    vulnerable_entries = [
        result for result in results if result["vulnerable"]
    ]

    total_vulnerabilities = sum(
        result["vulnerability_count"] for result in results
    )

    osv_report = {
        "project_name": report["project_name"],
        "total_dependencies_checked": len(results),
        "vulnerable_dependency_entries": len(vulnerable_entries),
        "total_vulnerability_records": total_vulnerabilities,
        "results": results
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as file:
        json.dump(osv_report, file, indent=4)

    print("\nOSV Scan Completed!")
    print("-------------------")
    print("Dependencies checked:", len(results))
    print("Vulnerable entries:", len(vulnerable_entries))
    print("Vulnerability records:", total_vulnerabilities)
    print("Report saved to:", OUTPUT_REPORT)


if __name__ == "__main__":
    main()
