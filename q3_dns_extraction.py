import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
ZEEK_DIR = BASE_DIR / "zeek_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "zeek" / "dns"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def parse_zeek_log(filepath):
    fields = []

    with filepath.open("r", encoding="utf-8") as infile:
        for line in infile:
            if line.startswith("#fields"):
                fields = line.strip().split("\t")[1:]
                continue

            if line.startswith("#") or not line.strip():
                continue

            values = line.rstrip("\n").split("\t")

            if not fields or len(values) != len(fields):
                continue

            record = dict(zip(fields, values))
            yield record

for dataset_dir in ZEEK_DIR.iterdir():
    if not dataset_dir.is_dir():
        continue

    dns_file = dataset_dir / "dns.log"

    if not dns_file.exists():
        print(f"Skipping {dataset_dir.name}: dns.log not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_dns.jsonl"
    record_count = 0

    with output_file.open("w", encoding="utf-8") as outfile:
        for record in parse_zeek_log(dns_file):
            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": record.get("ts"),
                "uid": record.get("uid"),
                "src_ip": record.get("id.orig_h"),
                "src_port": record.get("id.orig_p"),
                "dns_server": record.get("id.resp_h"),
                "dns_server_port": record.get("id.resp_p"),
                "protocol": record.get("proto"),
                "query": record.get("query"),
                "query_type": record.get("qtype_name"),
                "response_code": record.get("rcode_name"),
                "answers": record.get("answers"),
                "ttls": record.get("TTLs"),
                "rejected": record.get("rejected")
            }

            outfile.write(json.dumps(evidence) + "\n")
            record_count += 1

    print(f"{dataset_dir.name}: {record_count} DNS records extracted")

print("\nQ3 DNS extraction completed.")
