
import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def check_malicious_packages(dependencies):

    # Create one result for every dependency.
    # This preserves the original input order.
    results = []

    queries = []
    valid_indices = []

    for index, dependency in enumerate(dependencies):

        name = dependency.get("name")
        version = dependency.get("version")

        if (
            not name
            or not isinstance(name, str)
            or not name.strip()
            or not version
            or not isinstance(version, str)
            or version.strip().lower() == "unknown"
        ):
            results.append({
                "dependency": dependency,
                "status": "unknown",
                "confirmed_malicious": None,
                "malicious_record_count": 0,
                "malicious_records": []
            })
            continue

        # Reserve the correct position in the output.
        results.append(None)

        queries.append({
            "package": {
                "name": name,
                "ecosystem": "npm"
            },
            "version": version
        })

        valid_indices.append(index)

    # Query OSV in batches of up to 1000.
    for start in range(0, len(queries), 1000):

        batch_queries = queries[start:start + 1000]
        batch_indices = valid_indices[start:start + 1000]

        response = requests.post(
            OSV_BATCH_URL,
            json={"queries": batch_queries},
            timeout=60
        )

        response.raise_for_status()

        batch_results = response.json().get("results", [])

        if len(batch_results) != len(batch_indices):
            raise ValueError("Unexpected number of OSV results")

        for index, result in zip(batch_indices, batch_results):

            malicious_records = [
                vulnerability
                for vulnerability in result.get("vulns", [])
                if isinstance(vulnerability.get("id"), str)
                and vulnerability["id"].startswith("MAL-")
            ]

            results[index] = {
                "dependency": dependencies[index],
                "status": "checked",
                "confirmed_malicious": len(malicious_records) > 0,
                "malicious_record_count": len(malicious_records),
                "malicious_records": [
                    {
                        "id": record.get("id"),
                        "summary": record.get("summary", "")
                    }
                    for record in malicious_records
                ]
            }

    return results
