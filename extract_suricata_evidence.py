import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
SURICATA_DIR = BASE_DIR / "suricata_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "suricata"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

for dataset_dir in SURICATA_DIR.iterdir():
    if not dataset_dir.is_dir():
        continue

    eve_file = dataset_dir / "eve.json"

    if not eve_file.exists():
        print(f"Skipping {dataset_dir.name}: eve.json not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_alerts.jsonl"
    alert_count = 0

    with eve_file.open("r", encoding="utf-8") as infile, \
         output_file.open("w", encoding="utf-8") as outfile:

        for line in infile:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "alert":
                continue

            alert = event.get("alert", {})

            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "src_port": event.get("src_port"),
                "dest_ip": event.get("dest_ip"),
                "dest_port": event.get("dest_port"),
                "protocol": event.get("proto"),
                "signature": alert.get("signature"),
                "signature_id": alert.get("signature_id"),
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "action": alert.get("action")
            }

            outfile.write(json.dumps(evidence) + "\n")
            alert_count += 1

    print(f"{dataset_dir.name}: {alert_count} alerts extracted")

print("\nSuricata evidence extraction completed.")
