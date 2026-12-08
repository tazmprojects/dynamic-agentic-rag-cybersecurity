import json
from pathlib import Path

BASE_DIR = Path.home() / "cybersecurity_project"
OUTPUT_DIR = BASE_DIR / "semantic_chunks"
OUTPUT_FILE = OUTPUT_DIR / "evidence_chunks.jsonl"
SUMMARY_FILE = OUTPUT_DIR / "chunking_summary.json"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

chunks = []
summary = {}

def load_jsonl(path):
    records = []
    if not path.exists():
        print(f"Missing file: {path}")
        return records

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records

def get_timestamp(record, key1="first_observed", key2="last_observed"):
    start = record.get(key1, record.get("timestamp"))
    end = record.get(key2, record.get("timestamp"))
    return start, end

def make_text(record, evidence_type):
    dataset = record.get("dataset", "unknown")

    if evidence_type == "dns":
        return (
            f"Dataset {dataset}: Source IP {record.get('src_ip')} "
            f"queried DNS for {record.get('query')}. "
            f"Query type: {record.get('query_type')}. "
            f"Response code: {record.get('response_code')}. "
            f"Answers: {record.get('answers')}. "
            f"Observed {record.get('occurrence_count', 1)} times."
        )

    elif evidence_type == "http":
        return (
            f"Dataset {dataset}: Source IP {record.get('src_ip')} "
            f"made an HTTP {record.get('method')} request to host "
            f"{record.get('host')} at URI {record.get('uri')}. "
            f"HTTP status: {record.get('status_code')}. "
            f"Destination IPs: {record.get('destination_ips')}. "
            f"User agents: {record.get('user_agents')}. "
            f"Observed {record.get('occurrence_count', 1)} times."
        )

    elif evidence_type == "connection":
        return (
            f"Dataset {dataset}: Connection from {record.get('src_ip')}:{record.get('src_port')} "
            f"to {record.get('dest_ip')}:{record.get('dest_port')}. "
            f"Protocol: {record.get('proto')}. "
            f"Connection states: {record.get('connection_states')}. "
            f"Services: {record.get('services')}. "
            f"Total origin bytes: {record.get('total_orig_bytes')}. "
            f"Total response bytes: {record.get('total_resp_bytes')}. "
            f"Occurrences: {record.get('occurrence_count')}."
        )

    elif evidence_type == "ssl":
        return (
            f"Dataset {dataset}: SSL/TLS connection from {record.get('src_ip')} "
            f"to {record.get('dest_ip')}:{record.get('dest_port')}. "
            f"Server name: {record.get('server_name')}. "
            f"TLS version: {record.get('tls_version')}. "
            f"Ciphers: {record.get('ciphers')}. "
            f"Next protocols: {record.get('next_protocols')}. "
            f"Occurrences: {record.get('occurrence_count')}."
        )

    elif evidence_type == "alert":
        return (
            f"Dataset {dataset}: Security alert. "
            f"Source IP: {record.get('src_ip')}. "
            f"Destination IP: {record.get('dest_ip')}:{record.get('dest_port')}. "
            f"Protocol: {record.get('protocol')}. "
            f"Severity: {record.get('severity')}. "
            f"Signature: {record.get('signature')}. "
            f"Category: {record.get('category')}. "
            f"Action: {record.get('action')}."
        )

    elif evidence_type == "alert_aggregation":
        return (
            f"Dataset {dataset}: Aggregated security alerts. "
            f"Alert details: {json.dumps(record, ensure_ascii=False)}."
        )

    return json.dumps(record, ensure_ascii=False)

def add_chunks(records, evidence_type, source_file):
    for index, record in enumerate(records, start=1):
        dataset = record.get("dataset", "unknown")
        start, end = get_timestamp(record)

        chunk = {
            "chunk_id": f"{dataset}_{evidence_type}_{index:06d}",
            "dataset": dataset,
            "evidence_type": evidence_type,
            "source_file": source_file,
            "record_id": index,
            "timestamp_start": start,
            "timestamp_end": end,
            "text": make_text(record, evidence_type),
            "metadata": record
        }

        chunks.append(chunk)
        summary[evidence_type] = summary.get(evidence_type, 0) + 1
        summary[dataset] = summary.get(dataset, 0) + 1

# Q1: Priority alerts (per dataset)
q1_dir = BASE_DIR / "evidence" / "query_results"

for file in sorted(q1_dir.glob("*_q1_priority_alerts.jsonl")):
    records = load_jsonl(file)
    add_chunks(records, "alert", file.name)

# Q2: Alert aggregation (per dataset)
for file in sorted(q1_dir.glob("*_q2_aggregated.jsonl")):
    records = load_jsonl(file)
    add_chunks(records, "alert_aggregation", file.name)

# Q8-Q11: Aggregated Zeek evidence
aggregate_sources = {
    "q8_dns_aggregated.jsonl": "dns",
    "q9_http_aggregated.jsonl": "http",
    "q10_conn_aggregated.jsonl": "connection",
    "q11_ssl_aggregated.jsonl": "ssl",
}

for filename, evidence_type in aggregate_sources.items():
    file = q1_dir / filename
    records = load_jsonl(file)
    add_chunks(records, evidence_type, file.name)

# Write chunk corpus
with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    for chunk in chunks:
        f.write(json.dumps(chunk, ensure_ascii=False) + "\n")

# Write summary
summary_data = {
    "total_chunks": len(chunks),
    "chunks_by_evidence_type": {
        key: value for key, value in summary.items()
        if key in ["alert", "alert_aggregation", "dns", "http", "connection", "ssl"]
    },
    "chunks_by_dataset": {
        dataset: sum(1 for chunk in chunks if chunk["dataset"] == dataset)
        for dataset in sorted(set(chunk["dataset"] for chunk in chunks))
    },
    "output_file": str(OUTPUT_FILE)
}

with open(SUMMARY_FILE, "w", encoding="utf-8") as f:
    json.dump(summary_data, f, indent=2)

print("Semantic chunking completed.")
print(f"Total chunks: {len(chunks)}")
print(f"Output: {OUTPUT_FILE}")
print(f"Summary: {SUMMARY_FILE}")
