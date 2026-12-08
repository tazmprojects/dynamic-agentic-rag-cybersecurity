import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "suricata"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

groups = defaultdict(list)

# Group alerts by dataset and signature
for evidence_file in INPUT_DIR.glob("*_alerts.jsonl"):
    with evidence_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            alert = json.loads(line)
            key = (alert.get("dataset"), alert.get("signature"))
            groups[key].append(alert)

# Collect summaries per dataset
dataset_summaries = defaultdict(list)

for (dataset, signature), alerts in groups.items():
    timestamps = [
        alert["timestamp"]
        for alert in alerts
        if alert.get("timestamp")
    ]

    summary = {
        "dataset": dataset,
        "signature": signature,
        "occurrence_count": len(alerts),
        "severity_levels": sorted({
            alert["severity"]
            for alert in alerts
            if alert.get("severity") is not None
        }),
        "source_ips": sorted({
            alert["src_ip"]
            for alert in alerts
            if alert.get("src_ip")
        }),
        "destination_ips": sorted({
            alert["dest_ip"]
            for alert in alerts
            if alert.get("dest_ip")
        }),
        "first_observed": min(timestamps) if timestamps else None,
        "last_observed": max(timestamps) if timestamps else None,
        "actions": sorted({
            alert["action"]
            for alert in alerts
            if alert.get("action")
        })
    }

    dataset_summaries[dataset].append(summary)

# Write all summaries once per dataset
for dataset, summaries in dataset_summaries.items():
    output_file = OUTPUT_DIR / f"{dataset}_q2_aggregated.jsonl"

    with output_file.open("w", encoding="utf-8") as outfile:
        for summary in summaries:
            outfile.write(json.dumps(summary) + "\n")

    print(f"{dataset}: {len(summaries)} unique alert patterns aggregated")

print("\nQ2 alert aggregation completed.")
