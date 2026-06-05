# Interview Demo Walkthrough

Use this flow when presenting the project in an AI, ML, cybersecurity, SOC, detection engineering, or backend Python interview.

For a shorter spoken version, use [two_minute_demo_script.md](two_minute_demo_script.md).

## 1. Start The App

```bash
source .venv/bin/activate
python -m app.ml.train
python -m app.ml.anomaly
uvicorn app.main:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

Talk track:

> This is a monolithic FastAPI DPI platform. I kept the architecture intentionally simple for interview readability: packet ingestion, flow reconstruction, feature extraction, ML classification, anomaly detection, rule-based threats, IOC matching, MITRE mapping, and a Bootstrap dashboard.

## 2. Load Demo Data

Click `Load Demo Data`.

Expected result:

- Packets become non-zero.
- Flows become non-zero.
- Threats populate.
- Anomaly count populates.
- Protocol and timeline charts render.

Talk track:

> The demo loader inserts synthetic but realistic traffic: normal HTTP/HTTPS/DNS/VPN/Gaming traffic, an IOC match to a known C2 server, excessive DNS queries, port-scan behavior, an SSH SYN burst, unusual TCP-to-DNS usage, and large outbound transfer behavior.

## 3. Explain The Pipeline

Open `Traffic`.

Point out:

- 5-tuple flow grouping.
- Packet and byte counts.
- Predicted application labels.
- Classification confidence.

Talk track:

> Packets are normalized into SQLite, then grouped by source IP, destination IP, source port, destination port, and protocol. Flow-level features are extracted for ML and detection rules.

## 4. Explain ML

Open `Models`.

Point out:

- Random Forest/SVM/XGBoost training comparison.
- Active model.
- Accuracy and F1.
- Feature importance bars.

Talk track:

> The training pipeline compares multiple supervised classifiers and selects the best model by macro F1. Feature importance makes the model explainable: for example, throughput, packet rate, average packet size, and destination port strongly influence application classification.

If asked about XGBoost on macOS:

> XGBoost is supported, but macOS needs the OpenMP runtime. If `libomp` is missing, the trainer skips XGBoost gracefully and still compares Random Forest and SVM.

## 5. Explain Threat Detection

Open `Threats`.

Point out:

- Severity.
- Threat type.
- MITRE technique.
- Evidence.
- Explanation.

Talk track:

> This combines deterministic detection logic with threat intelligence. IOC matches identify malicious IPs/domains, rules detect behaviors like port scanning and large transfers, and each detection maps to MITRE ATT&CK.

Examples:

- Port Scan -> `T1046 Network Service Discovery`
- Large Outbound Transfer -> `T1041 Exfiltration Over C2 Channel`
- Brute Force / SYN-heavy behavior -> `T1110 Brute Force`
- DNS C2 indicator -> `T1071.004 DNS`

## 6. Explain Anomalies

Open `Anomalies`.

Point out:

- Anomaly score.
- Detector name.
- Human-readable explanation.
- Suggested action.

Talk track:

> The anomaly layer uses Isolation Forest plus transparent security heuristics. Scores are normalized to 0-100 so a SOC analyst can triage quickly.

## 7. Upload PCAP

Generate the sample PCAP if needed:

```bash
python scripts/generate_demo_pcap.py
```

Then upload:

```text
data/sample/demo_traffic.pcap
```

Talk track:

> PCAP upload uses `dpkt`, which is fast and lightweight. Live capture uses Scapy, while PCAP ingestion is easier to demo because it is deterministic and does not require elevated privileges.

## 8. Good Interview Questions To Expect

Question:

> Where does the training data come from?

Answer:

> The repo includes a small sample dataset for demos, but the intended Phase 0 is preparing public datasets such as CICIDS2017, UNSW-NB15, and TON_IOT into the same feature schema. The dataset folders and loader are designed for that workflow.

Question:

> Why a monolith?

Answer:

> For this interview project, clarity matters more than distributed-systems complexity. Every module is understandable by one engineer and can be run locally.

Question:

> How would you productionize it?

Answer:

> I would add authenticated users, durable migration tooling, background capture workers, retention policies, a real threat-intel feed updater, SHAP explainability, monitoring, and eventually move capture/analytics workloads into separate services only when scale requires it.
