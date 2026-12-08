import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path.home() / "cybersecurity_project"
INPUT_DIR = BASE_DIR / "evidence" / "zeek" / "ssl"
OUTPUT_DIR = BASE_DIR / "evidence" / "query_results"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

groups = defaultdict(lambda: {
    "count": 0,
    "timestamps": [],
    "uids": set(),
    "ciphers": set(),
    "curves": set(),
    "tls_versions": set(),
    "cert_fingerprints": set(),
    "client_cert_fingerprints": set(),
    "last_alerts": set(),
    "next_protocols": set(),
    "established_values": set(),
    "sni_matches": set()
})

for input_file in INPUT_DIR.glob("*_ssl.jsonl"):

    with input_file.open("r", encoding="utf-8") as infile:
        for line in infile:
            record = json.loads(line)

            key = (
                record.get("dataset"),
                record.get("src_ip"),
                record.get("dest_ip"),
                record.get("dest_port"),
                record.get("server_name"),
                record.get("tls_version")
            )

            group = groups[key]
            group["count"] += 1

            timestamp = record.get("timestamp")
            if timestamp and timestamp != "-":
                group["timestamps"].append(float(timestamp))

            uid = record.get("uid")
            if uid and uid != "-":
                group["uids"].add(uid)

            for field, target in [
                ("cipher", "ciphers"),
                ("curve", "curves"),
                ("cert_chain_fingerprints", "cert_fingerprints"),
                ("client_cert_fingerprints", "client_cert_fingerprints"),
                ("last_alert", "last_alerts"),
                ("next_protocol", "next_protocols"),
                ("established", "established_values"),
                ("sni_matches_cert", "sni_matches")
            ]:
                value = record.get(field)
                if value and value != "-":
                    group[target].add(value)


output_file = OUTPUT_DIR / "q11_ssl_aggregated.jsonl"

with output_file.open("w", encoding="utf-8") as outfile:

    for key, group in groups.items():

        dataset, src_ip, dest_ip, dest_port, server_name, tls_version = key
        timestamps = group["timestamps"]

        summary = {
            "dataset": dataset,
            "src_ip": src_ip,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "server_name": server_name,
            "tls_version": tls_version,
            "occurrence_count": group["count"],
            "ciphers": sorted(group["ciphers"]),
            "curves": sorted(group["curves"]),
            "certificate_fingerprints": sorted(group["cert_fingerprints"]),
            "client_certificate_fingerprints": sorted(group["client_cert_fingerprints"]),
            "last_alerts": sorted(group["last_alerts"]),
            "next_protocols": sorted(group["next_protocols"]),
            "established_values": sorted(group["established_values"]),
            "sni_matches_cert": sorted(group["sni_matches"]),
            "uids": sorted(group["uids"]),
            "first_observed": min(timestamps) if timestamps else None,
            "last_observed": max(timestamps) if timestamps else None
        }

        outfile.write(json.dumps(summary) + "\n")

print(f"SSL/TLS groups created: {len(groups)}")
print(f"Output: {output_file}")
print("Q11 SSL/TLS aggregation completed.")
