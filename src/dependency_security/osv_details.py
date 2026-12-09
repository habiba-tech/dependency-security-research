
import requests

OSV_DETAILS_URL = "https://api.osv.dev/v1/vulns/"


def get_vulnerability_details(vulnerability_id):
    url = OSV_DETAILS_URL + vulnerability_id

    response = requests.get(url, timeout=30)
    response.raise_for_status()

    data = response.json()

    severity = []

    for item in data.get("severity", []):
        severity.append({
            "type": item.get("type"),
            "score": item.get("score")
        })

    
    affected_versions = []

    for affected in data.get("affected", []):
        package = affected.get("package", {})

        for version_range in affected.get("ranges", []):
            events = version_range.get("events", [])

            affected_versions.append({
                "package": package.get("name"),
                "ecosystem": package.get("ecosystem"),
                "range_type": version_range.get("type"),
                "events": events
            })

    return {
        "id": data.get("id"),
        "summary": data.get("summary", ""),
        "severity": severity,
        "affected_versions": affected_versions,
        "references": data.get("references", [])
    }
