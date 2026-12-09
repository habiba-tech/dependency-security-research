from src.dependency_security.malicious_checker import (
    check_malicious_packages
)

test_dependencies = [
    {
        "name": "express",
        "version": "unknown"
    }
]


results = check_malicious_packages(test_dependencies)

for result in results:
    dependency = result["dependency"]

    print("Package:", dependency["name"])
    print("Version:", dependency["version"])
    print("Confirmed malicious:", result["confirmed_malicious"])
    print("Malicious records:", result["malicious_record_count"])