from src.dependency_security.version_checker import (
    is_version_affected
)

events = [
    {"introduced": "0"}
]

print("Version 1.0.0:", is_version_affected("1.0.0", events))
print("Version 10.0.0:", is_version_affected("10.0.0", events))