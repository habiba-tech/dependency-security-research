
import unittest
import tempfile
import json

from pathlib import Path

from src.dependency_security.analyzer import (
    analyze_project,
    analyze_modern_lockfile
)


class TestDependencyAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

        package_data = {
            "name": "test-project",
            "dependencies": {
                "express": "^4.18.2"
            },
            "devDependencies": {
                "jest": "^29.0.0"
            }
        }

        lock_data = {
            "name": "test-project",
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/express": {
                    "version": "4.18.2",
                    "dev": False
                },
                "node_modules/accepts": {
                    "version": "1.3.8",
                    "dev": False
                },
                "node_modules/jest": {
                    "version": "29.0.0",
                    "dev": True
                }
            }
        }

        (self.project_path / "package.json").write_text(
            json.dumps(package_data),
            encoding="utf-8"
        )

        (self.project_path / "package-lock.json").write_text(
            json.dumps(lock_data),
            encoding="utf-8"
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_total_dependencies(self):
        report = analyze_project(self.project_path)
        self.assertEqual(report["total_dependencies"], 3)

    def test_direct_dependencies(self):
        report = analyze_project(self.project_path)
        self.assertEqual(report["direct_dependencies"], 2)

    def test_transitive_dependencies(self):
        report = analyze_project(self.project_path)
        self.assertEqual(report["transitive_dependencies"], 1)

    def test_project_name(self):
        report = analyze_project(self.project_path)
        self.assertEqual(report["project_name"], "test-project")

    def test_nested_package_is_transitive(self):
        lock_data = {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/express": {
                    "version": "4.18.2"
                },
                "node_modules/express/node_modules/accepts": {
                    "version": "1.3.8"
                }
            }
        }

        direct = {"express": {"production"}}

        result = analyze_modern_lockfile(lock_data, direct)

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["dependency_type"], "direct")
        self.assertEqual(result[1]["dependency_type"], "transitive")


if __name__ == "__main__":
    unittest.main()
