# AI-Powered DPI Traffic Analytics Platform

A monolithic FastAPI project that demonstrates a passive, metadata-based DPI/NDR pipeline for cybersecurity interviews. It ingests live packets or PCAP files, reconstructs flows, extracts ML features, classifies traffic, detects anomalies, matches threat intelligence IOCs, maps threats to MITRE ATT&CK, and visualizes everything in a Bootstrap dashboard.

![Dashboard](screenshot/home.png)

## Features

- Live packet capture with Scapy
- PCAP upload and parsing with dpkt
- SQLite storage for packets, flows, threats, anomalies, models, and IOCs
- 5-tuple flow reconstruction
- Feature extraction for ML
- Random Forest/SVM/XGBoost traffic classification
- Isolation Forest anomaly detection
- Rule-based threat detection and IOC matching
- MITRE ATT&CK mapping
- Jinja2 + Bootstrap + Chart.js dashboard
- Built-in demo data and synthetic PCAP generator

## Run

```bash
cd /Users/hritikkumar/Documents/timepass/dpi-analytics-ai-powered
source .venv/bin/activate
python -m app.ml.train
python -m app.ml.anomaly
uvicorn app.main:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

API docs:

```text
http://127.0.0.1:8000/docs
```

## Demo

In the dashboard, click `Load Demo Data` to populate packets, flows, threats, anomalies, and charts.

You can also upload the generated sample PCAP:

```text
data/sample/demo_traffic.pcap
```

## Screenshots

![Traffic](screenshot/trafic.png)

![Threats](screenshot/threats.png)

![Anomalies](screenshot/anomalies.png)

![Models](screenshot/models.png)

## Notes

This is a passive metadata and flow-based DPI project. It does not perform inline packet blocking, TLS decryption, or full payload/file reconstruction. Those are natural v2 extensions.
