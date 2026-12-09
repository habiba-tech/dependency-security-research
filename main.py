
from src.dependency_security.analyzer import analyze_project, save_report


PROJECT_PATH = "datasets/projects/real_npm_test"
REPORT_PATH = "datasets/reports/dependency_report.json"


def main():
    try:
        report = analyze_project(PROJECT_PATH)
        save_report(report, REPORT_PATH)

        print("\nDependency Analysis Completed!")
        print("--------------------------------")
        print("Project:", report["project_name"])
        print("Total dependencies:", report["total_dependencies"])
        print("Direct dependencies:", report["direct_dependencies"])
        print("Transitive dependencies:", report["transitive_dependencies"])
        print("\nReport saved to:", REPORT_PATH)

    except (FileNotFoundError, ValueError) as error:
        print("Error:", error)
    except Exception as error:
        print("Unexpected error:", error)


if __name__ == "__main__":
    main()
