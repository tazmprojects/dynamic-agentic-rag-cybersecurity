import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
ZEEK_DIR = BASE_DIR / "zeek_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "zeek" / "conn"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_zeek_log(filepath):
    fields = []

    with filepath.open("r", encoding="utf-8") as infile:
        for line in infile:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                continue

            if line.startswith("#") or not line.strip():
                continue

            values = line.rstrip("\n").split("\t")

            if not fields or len(values) != len(fields):
                continue

            yield dict(zip(fields, values))


for dataset_dir in ZEEK_DIR.iterdir():
    if not dataset_dir.is_dir():
        continue

    conn_file = dataset_dir / "conn.log"

    if not conn_file.exists():
        print(f"Skipping {dataset_dir.name}: conn.log not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_conn.jsonl"
    record_count = 0

    with output_file.open("w", encoding="utf-8") as outfile:
        for record in parse_zeek_log(conn_file):

            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": record.get("ts"),
                "uid": record.get("uid"),
                "src_ip": record.get("id.orig_h"),
                "src_port": record.get("id.orig_p"),
                "dest_ip": record.get("id.resp_h"),
                "dest_port": record.get("id.resp_p"),
                "protocol": record.get("proto"),
                "service": record.get("service"),
                "duration": record.get("duration"),
                "orig_bytes": record.get("orig_bytes"),
                "resp_bytes": record.get("resp_bytes"),
                "conn_state": record.get("conn_state"),
                "local_orig": record.get("local_orig"),
                "local_resp": record.get("local_resp"),
                "missed_bytes": record.get("missed_bytes"),
                "history": record.get("history"),
                "orig_pkts": record.get("orig_pkts"),
                "orig_ip_bytes": record.get("orig_ip_bytes"),
                "resp_pkts": record.get("resp_pkts"),
                "resp_ip_bytes": record.get("resp_ip_bytes"),
                "tunnel_parents": record.get("tunnel_parents"),
                "ip_proto": record.get("ip_proto")
            }

            outfile.write(json.dumps(evidence) + "\n")
            record_count += 1

    print(f"{dataset_dir.name}: {record_count} connection records extracted")

print("\nQ6 connection evidence extraction completed.")
