import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "suricata"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

priority_alerts = defaultdict(list)

for evidence_file in INPUT_DIR.glob("*_alerts.jsonl"):
    with evidence_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            alert = json.loads(line)

            severity = alert.get("severity")

            if severity in (1, 2):
                priority_alerts[alert["dataset"]].append(alert)

for dataset, alerts in priority_alerts.items():
    output_file = OUTPUT_DIR / f"{dataset}_q1_priority_alerts.jsonl"

    with output_file.open("w", encoding="utf-8") as outfile:
        for alert in alerts:
            outfile.write(json.dumps(alert) + "\n")

    print(f"{dataset}: {len(alerts)} priority alerts")

print("\nQ1 extraction completed.")
