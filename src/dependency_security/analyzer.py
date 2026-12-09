
import json
from pathlib import Path


DEPENDENCY_SECTIONS = {
    "dependencies": "production",
    "devDependencies": "development",
    "optionalDependencies": "optional",
    "peerDependencies": "peer",
}

def package_name_from_path(package_path):
    if not package_path:
        return None

    return package_path.rsplit("node_modules/", 1)[-1]

def load_json(file_path):
    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def get_direct_dependencies(package_data):
    direct = {}

    for section, category in DEPENDENCY_SECTIONS.items():
        for name in package_data.get(section, {}):
            direct.setdefault(name, set()).add(category)

    return direct


def classify_environment(package, direct_categories):
    if direct_categories:
        environments = set()

        for category in direct_categories:
            if category in ("production", "optional", "peer"):
                environments.add("production")
            elif category == "development":
                environments.add("development")

        if len(environments) > 1:
            return "mixed"

        if environments:
            return next(iter(environments))

    if package.get("dev") is True:
        return "development"

    if package.get("dev") is False:
        return "production"

    return "unknown"



def analyze_modern_lockfile(lock_data, direct_dependencies):
    results = []
    packages = lock_data.get("packages", {})

    for package_path, package_info in packages.items():
        if not package_path:
            continue

        name = package_name_from_path(package_path)

        if not name:
            continue

        is_root_level = (
            package_path.startswith("node_modules/")
            and package_path.count("node_modules/") == 1
        )

        categories = (
            direct_dependencies.get(name, set())
            if is_root_level else set()
        )

        dependency_type = (
            "direct" if is_root_level and categories
            else "transitive"
        )

        results.append({
            "name": name,
            "version": package_info.get("version", "unknown"),
            "dependency_type": dependency_type,
            "environment": classify_environment(
                package_info, categories
            ),
            "package_path": package_path,
            "optional": package_info.get("optional", False),
        })

    return results


def analyze_legacy_lockfile(lock_data, direct_dependencies):
    results = []

    def walk(dependencies, parent_path=""):
        for name, info in dependencies.items():
            current_path = (
                f"{parent_path}/node_modules/{name}"
                if parent_path
                else f"node_modules/{name}"
            )

            categories = direct_dependencies.get(name, set())

            results.append({
                "name": name,
                "version": info.get("version", "unknown"),
                "dependency_type": (
                    "direct" if not parent_path and categories
                    else "transitive"
                ),
                "environment": classify_environment(info, categories),
                "package_path": current_path,
                "optional": info.get("optional", False),
            })

            walk(info.get("dependencies", {}), current_path)

    walk(lock_data.get("dependencies", {}))
    return results


def analyze_project(project_directory):
    project_path = Path(project_directory)

    package_file = project_path / "package.json"
    lock_file = project_path / "package-lock.json"

    if not package_file.exists():
        raise FileNotFoundError("package.json was not found.")

    if not lock_file.exists():
        raise FileNotFoundError("package-lock.json was not found.")

    package_data = load_json(package_file)
    lock_data = load_json(lock_file)

    direct_dependencies = get_direct_dependencies(package_data)

    if "packages" in lock_data:
        dependencies = analyze_modern_lockfile(
            lock_data, direct_dependencies
        )
    else:
        dependencies = analyze_legacy_lockfile(
            lock_data, direct_dependencies
        )

    return {
        "project_name": package_data.get("name", project_path.name),
        "lockfile_version": lock_data.get("lockfileVersion", 1),
        "total_dependencies": len(dependencies),
        "direct_dependencies": sum(
            item["dependency_type"] == "direct"
            for item in dependencies
        ),
        "transitive_dependencies": sum(
            item["dependency_type"] == "transitive"
            for item in dependencies
        ),
        "dependencies": dependencies,
    }


def save_report(report, output_file):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)
