
from src.dependency_security.version_checker import (
    is_version_affected
)

# Real OSV advisory range for minimatch
events = [
    {"introduced": "7.0.0"},
    {"fixed": "11.0.1"}
]

print(
    "minimatch 10.2.6:",
    is_version_affected("10.2.6", events)
)

print(
    "minimatch 11.0.1:",
    is_version_affected("11.0.1", events)
)
package_name = "minimatch"
installed_version = "10.2.6"

result = is_version_affected(installed_version, events)

print("Package:", package_name)
print("Installed version:", installed_version)
print("Affected by this advisory:", result)
