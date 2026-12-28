"""Validate the JSON report from the CI Bandit scan."""
import json
import sys
from pathlib import Path

report = json.load(sys.stdin)
if report["errors"] or report["results"]:
    print(json.dumps(report, indent=2))
    sys.exit("Bandit reported scan errors or security findings.")
for name, metrics in report["metrics"].items():
    if Path(name) == Path("app.py") and metrics["loc"] > 0:
        print("Bandit scanned app.py successfully.")
        break
else:
    sys.exit("Bandit did not scan app.py.")
