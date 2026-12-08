import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
ZEEK_DIR = BASE_DIR / "zeek_logs"
OUTPUT_DIR = BASE_DIR / "evidence" / "zeek" / "ssl"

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

    ssl_file = dataset_dir / "ssl.log"

    if not ssl_file.exists():
        print(f"Skipping {dataset_dir.name}: ssl.log not found")
        continue

    output_file = OUTPUT_DIR / f"{dataset_dir.name}_ssl.jsonl"
    record_count = 0

    with output_file.open("w", encoding="utf-8") as outfile:
        for record in parse_zeek_log(ssl_file):

            evidence = {
                "dataset": dataset_dir.name,
                "timestamp": record.get("ts"),
                "uid": record.get("uid"),
                "src_ip": record.get("id.orig_h"),
                "src_port": record.get("id.orig_p"),
                "dest_ip": record.get("id.resp_h"),
                "dest_port": record.get("id.resp_p"),
                "tls_version": record.get("version"),
                "cipher": record.get("cipher"),
                "curve": record.get("curve"),
                "server_name": record.get("server_name"),
                "resumed": record.get("resumed"),
                "last_alert": record.get("last_alert"),
                "next_protocol": record.get("next_protocol"),
                "established": record.get("established"),
                "ssl_history": record.get("ssl_history"),
                "cert_chain_fingerprints": record.get("cert_chain_fps"),
                "client_cert_fingerprints": record.get("client_cert_chain_fps"),
                "sni_matches_cert": record.get("sni_matches_cert")
            }

            outfile.write(json.dumps(evidence) + "\n")
            record_count += 1

    print(f"{dataset_dir.name}: {record_count} TLS records extracted")

print("\nQ7 TLS evidence extraction completed.")
