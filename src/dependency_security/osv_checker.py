
import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def check_package_vulnerabilities(dependencies):
    queries = []

    for dependency in dependencies:
        name = dependency.get("name")
        version = dependency.get("version")

        if not name or not version or version == "unknown":
            queries.append(None)
            continue

        queries.append({
            "package": {
                "name": name,
                "ecosystem": "npm"
            },
            "version": version
        })

    results = []

    valid_indices = [
        index for index, query in enumerate(queries)
        if query is not None
    ]

    for start in range(0, len(valid_indices), 1000):
        batch_indices = valid_indices[start:start + 1000]
        batch_queries = [queries[i] for i in batch_indices]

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
            vulnerabilities = result.get("vulns", [])

            results.append({
                "dependency": dependencies[index],
                "vulnerable": len(vulnerabilities) > 0,
                "vulnerability_count": len(vulnerabilities),
                "vulnerabilities": [
                    {
                        "id": vulnerability.get("id"),
                        "summary": vulnerability.get("summary", ""),
                        "details": vulnerability.get("details", "")
                    }
                    for vulnerability in vulnerabilities
                ]
            })

    return results
