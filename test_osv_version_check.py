
import json
from pathlib import Path

from src.dependency_security.osv_details import (
    get_vulnerability_details
)
from src.dependency_security.version_checker import (
    is_version_affected
)

REPORT_PATH = Path(
    "datasets/reports/osv_vulnerability_report.json"
)

OUTPUT_PATH = Path(
    "datasets/reports/version_checked_report.json"
)


def main():

    with open(REPORT_PATH, "r", encoding="utf-8") as file:
        report = json.load(file)

    dependencies = report.get("results", [])

    checked_results = []
    advisory_cache = {}

    for item in dependencies:

        dependency = item.get("dependency", {})

        package_name = dependency.get("name")
        installed_version = dependency.get("version")

        for vulnerability in item.get("vulnerabilities", []):

            vulnerability_id = vulnerability.get("id")

            if not vulnerability_id:
                continue

            try:
                if vulnerability_id not in advisory_cache:
                    advisory_cache[vulnerability_id] = (
                        get_vulnerability_details(vulnerability_id)
                    )

                details = advisory_cache[vulnerability_id]

                matching_ranges = [
                    affected
                    for affected in details.get(
                        "affected_versions", []
                    )
                    if (
                        affected.get("package") == package_name
                        and affected.get("ecosystem") == "npm"
                    )
                ]

                if not matching_ranges:
                    affected_status = None
                else:
                    range_results = []

                    for affected in matching_ranges:

                        if affected.get("range_type") != "SEMVER":
                            range_results.append(None)
                            continue

                        range_results.append(
                            is_version_affected(
                                installed_version,
                                affected.get("events", [])
                            )
                        )

                    if True in range_results:
                        affected_status = True
                    elif None in range_results:
                        affected_status = None
                    else:
                        affected_status = False

                checked_results.append({
                    "package": package_name,
                    "installed_version": installed_version,
                    "dependency_type": dependency.get(
                        "dependency_type"
                    ),
                    "environment": dependency.get("environment"),
                    "vulnerability_id": vulnerability_id,
                    "affected_by_advisory": affected_status
                })

            except Exception as error:
                print(
                    f"Error checking {vulnerability_id}: {error}"
                )

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(checked_results, file, indent=4)

    affected_count = sum(
        result["affected_by_advisory"] is True
        for result in checked_results
    )

    not_affected_count = sum(
        result["affected_by_advisory"] is False
        for result in checked_results
    )

    unknown_count = sum(
        result["affected_by_advisory"] is None
        for result in checked_results
    )

    print("\nVersion-range checking completed.")
    print("Advisory checks:", len(checked_results))
    print("Affected:", affected_count)
    print("Not affected:", not_affected_count)
    print("Unknown:", unknown_count)
    print("Report saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
