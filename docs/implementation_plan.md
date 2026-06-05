# Development Roadmap

## Phase 0: Datasets

Prepare public cybersecurity datasets before live deployment:

- CICIDS2017
- UNSW-NB15
- TON_IOT

Normalize into the project feature schema and train baseline models before relying on live traffic.

## Phase 1: Foundation

- FastAPI app
- SQLite schema initializer
- Jinja2 templates
- Bootstrap dashboard shell

## Phase 2: Packet Capture

- Bounded live capture with Scapy
- PCAP upload parsing with dpkt
- Packet normalization and storage

## Phase 3: Flow Reconstruction

- 5-tuple grouping
- Duration, packet, byte, and rate metrics
- SQLite flow upserts

## Phase 4: Feature Extraction

- Flow features
- TCP flag counts
- Protocol encoding
- Inter-arrival statistics

## Phase 5: ML Classification

- Random Forest
- SVM
- XGBoost when installed
- Model comparison by macro F1
- Feature importance for tree models

## Phase 6: Anomaly Detection

- Isolation Forest
- Heuristic score reinforcement
- 0-100 anomaly score

## Phase 7: Threat Detection

- IOC matching
- Excessive DNS
- Large outbound transfer
- Port scan
- Connection burst
- Unusual protocol usage
- MITRE ATT&CK mapping

## Phase 8: Dashboard

- Dashboard metrics
- Protocol distribution
- Traffic timeline
- Threat timeline
- Anomaly trend
- Model and dataset status
- Demo data loader
- PCAP upload control
- Manual pipeline trigger

## Phase 9: Tests

- Unit tests for parsing, flows, features, and rules
- API tests for dashboard and data endpoints
- Model tests for training output
