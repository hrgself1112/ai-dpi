# Architecture

The platform is a single FastAPI monolith. Each module has a narrow purpose so the whole system can be explained without distributed-systems overhead.

```text
Browser Dashboard
  |
FastAPI Routes
  |
Capture / PCAP Ingestion
  |
Packet Parser
  |
SQLite packets
  |
Flow Reconstruction
  |
SQLite flows
  |
Feature Extraction
  |
+----------------+----------------+----------------+
| Classifier     | Anomaly Model  | Threat Engine  |
| RF/SVM/XGBoost | IsolationForest| Rules + IOCs   |
+----------------+----------------+----------------+
         |
MITRE Mapping + Explanation Service
         |
SQLite anomalies / threats / models
```

## Design Decisions

- SQLite keeps setup simple and transparent.
- Bounded live capture avoids custom worker/thread orchestration in v1.
- PCAP upload is the easiest reliable demo path.
- The ML pipeline is reusable for public datasets and sample data.
- Rule detections are explicit so security interviewers can inspect logic.
- Explanations are deterministic Python summaries, not an external LLM dependency.

