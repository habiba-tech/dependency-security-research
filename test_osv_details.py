
from src.dependency_security.osv_details import get_vulnerability_details

vulnerability_ids = [
    "GHSA-3g3m-2fjr-6pw4",
    "GHSA-c6wh-w8c3-cv3g",
    "GHSA-qxr8-q827-836c",
    "GHSA-c859-jr93-m5j4",
    "GHSA-g3hv-75wg-m249"
]

for vulnerability_id in vulnerability_ids:
    try:
        result = get_vulnerability_details(vulnerability_id)

        print("\n" + "=" * 60)
        print("ID:", result["id"])
        print("Summary:", result["summary"])

        print("\nSeverity:")
        for item in result["severity"]:
            print("Type:", item["type"])
            print("Score:", item["score"])

        print("\nFixed versions:")
        for item in result["affected_versions"]:
            print(item)

    except Exception as error:
        print("Error for", vulnerability_id, ":", error)
