# Deep Study Guide

This guide explains how the DPI platform works end to end so you can study it deeply and explain it clearly in interviews.

## 1. Big Picture

This project is a monolithic AI-powered Deep Packet Inspection platform.

The full pipeline is:

```text
Live Capture / PCAP Upload
        |
        v
Packet Parsing
        |
        v
SQLite packets table
        |
        v
Flow Reconstruction
        |
        v
SQLite flows table
        |
        v
Feature Extraction
        |
        +--> Traffic Classification
        +--> Anomaly Detection
        +--> Threat Rules + IOC Matching
                  |
                  v
          MITRE Mapping + Explanations
                  |
                  v
          Dashboard + API
```

The project is intentionally a simple monolith. That makes it easier to understand, demo, test, and explain in an interview.

## 2. FastAPI Application

Main file:

```text
app/main.py
```

This creates the FastAPI app, initializes the database on startup, mounts static assets, serves Jinja2 pages, and registers all API routers.

Important routes:

- `/` dashboard
- `/traffic`
- `/anomalies-view`
- `/threats-view`
- `/models-view`
- `/status`
- `/docs` OpenAPI documentation

Interview explanation:

> FastAPI serves both APIs and server-rendered dashboard pages. I used Jinja2 and Bootstrap to keep the frontend simple and avoid React-level complexity.

## 3. Configuration

Main file:

```text
app/config.py
```

This defines paths and simple runtime settings:

- SQLite database path
- sample data directory
- ML artifact directory
- anomaly thresholds
- threat-rule thresholds
- model artifact paths

Interview explanation:

> I kept configuration explicit and small. For a real deployment, these values would move to environment variables or a secrets/config system.

## 4. Database Layer

Main file:

```text
app/database.py
```

SQLite tables:

- `packets`
- `flows`
- `anomalies`
- `threats`
- `indicators`
- `models`
- `system_metrics`

The database layer provides:

- schema initialization
- insert helpers
- query helpers
- IOC seeding
- demo data reset

Why SQLite?

> SQLite is enough for a laptop interview demo. It avoids infrastructure setup while still showing real persistence, schemas, indexes, and queryable state.

Production answer:

> In production, I would likely move packets and flows to PostgreSQL or a time-series/search stack depending on scale and query needs.

## 5. Packet Capture

Files:

```text
app/capture/live_capture.py
app/capture/pcap_ingest.py
app/capture/packet_parser.py
```

There are two ingestion paths.

Live capture:

- Uses Scapy.
- Captures packets for a bounded time window.
- Parses IP/TCP/UDP/DNS metadata.
- Stores normalized packet rows in SQLite.

PCAP upload:

- Uses `dpkt`.
- Reads uploaded `.pcap` files.
- Parses packet metadata.
- Stores packet rows.
- Runs the detection pipeline.

Captured fields:

- source IP
- destination IP
- source port
- destination port
- protocol
- packet length
- TCP flags
- TTL
- timestamp
- DNS query when available

Interview explanation:

> Scapy is convenient for live capture, while dpkt is lightweight and fast for PCAP parsing. I normalize both sources into the same packet schema so the rest of the pipeline does not care where the data came from.

## 6. Flow Reconstruction

Main file:

```text
app/flows/flow_engine.py
```

Packets are grouped into flows using a 5-tuple:

```text
source_ip
destination_ip
source_port
destination_port
protocol
```

For each flow, the engine calculates:

- total packets
- total bytes
- start time
- end time
- duration
- average packet size
- packets per second
- bytes per second

The flow is stored in the `flows` table.

Interview explanation:

> Flow reconstruction turns raw packet-level events into behavior-level records. ML and detection rules work better on flows because flows summarize communication patterns.

Limitation:

> This v1 uses unidirectional 5-tuple flows. A production system might also build bidirectional conversations and TCP session reassembly.

## 7. Feature Extraction

Main file:

```text
app/features/extractor.py
```

The feature extractor converts flows into numeric ML features.

Feature columns include:

- packet count
- byte count
- flow duration
- average packet size
- TCP SYN count
- TCP ACK count
- TCP FIN count
- TCP RST count
- packet rate
- bytes per second
- protocol one-hot encoding
- destination port
- inter-arrival mean
- inter-arrival standard deviation

Why this matters:

> ML models cannot directly understand packet objects or strings. Feature extraction turns traffic behavior into a numeric vector.

Interview explanation:

> I selected features that are explainable and security-relevant. For example, SYN-heavy traffic may indicate scanning or brute force, while high bytes per second may suggest exfiltration or streaming.

## 8. Datasets

Files:

```text
data/sample/sample_flows.csv
datasets/README.md
app/ml/dataset_loader.py
```

The project includes a small sample dataset for demos.

The intended public datasets are:

- CICIDS2017
- UNSW-NB15
- TON_IOT

The dataset loader can:

- read the local sample CSV
- normalize some common public-dataset column names
- infer traffic labels from destination ports when application labels are missing

Interview answer to "Where did the training data come from?":

> The repo includes a small sample dataset to make the project runnable immediately. The realistic Phase 0 is to prepare public cybersecurity datasets like CICIDS2017, UNSW-NB15, and TON_IOT into the same feature schema, then train the models before live deployment.

## 9. Traffic Classification

Files:

```text
app/ml/train.py
app/ml/classifier.py
app/ml/evaluator.py
```

Training pipeline:

1. Load dataset.
2. Build feature matrix.
3. Split train/test.
4. Train candidate models.
5. Evaluate metrics.
6. Select best model by macro F1.
7. Save model artifact.
8. Store model metadata in SQLite.

Models:

- Random Forest
- SVM
- XGBoost when available

Metrics:

- accuracy
- precision
- recall
- F1 score
- confusion matrix

Feature importance:

- Extracted for tree-based models.
- Displayed on the Models page.

Interview explanation:

> I compare multiple supervised models and select the best model by macro F1 because traffic classes can be imbalanced. I also expose feature importance so the model is explainable.

XGBoost note:

> On macOS, XGBoost may require `libomp`. If the native library is unavailable, the trainer gracefully skips XGBoost instead of failing the whole pipeline.

## 10. Classification Inference

Main file:

```text
app/ml/classifier.py
```

For each stored flow:

1. Extract features.
2. Load active classifier artifact.
3. Predict application label.
4. Estimate confidence.
5. Store prediction on the flow.

If no trained model exists:

- Uses a transparent destination-port heuristic.

Interview explanation:

> The fallback heuristic keeps the demo robust, but the intended path is trained model inference. This is useful in interviews because the app works before and after training.

## 11. Anomaly Detection

Main file:

```text
app/ml/anomaly.py
```

The anomaly detector uses:

- Isolation Forest
- transparent security heuristics

It detects patterns such as:

- DDoS-like high packet rate
- data exfiltration-like large transfers
- SYN-heavy brute-force or flood behavior
- statistical outliers

Each anomaly gets:

- anomaly type
- score from 0-100
- risk level
- explanation
- suggested action

Interview explanation:

> Isolation Forest is useful for unsupervised anomaly detection because it learns what normal flow feature distributions look like and flags flows that are easier to isolate.

Why combine heuristics?

> Pure ML scores can be hard to explain. Security heuristics make high-confidence behaviors easier to justify to analysts.

## 12. Threat Detection

Files:

```text
app/threats/engine.py
app/threats/rules.py
app/threats/ioc.py
app/threats/mitre.py
```

The threat engine detects:

- IOC IP matches
- IOC domain matches
- excessive DNS queries
- large outbound transfers
- port scans
- suspicious connection bursts
- unusual protocol usage

Threat intelligence:

```text
data/sample/sample_iocs.csv
```

IOC types:

- malicious IP
- malicious domain
- known C2 server

Interview explanation:

> I combine behavior-based rules and threat-intelligence indicators. IOC matching catches known bad infrastructure, while behavioral rules catch suspicious patterns even when the destination is unknown.

## 13. MITRE ATT&CK Mapping

Main file:

```text
app/threats/mitre.py
```

Examples:

- Port Scan -> `T1046 Network Service Discovery`
- Large Outbound Transfer -> `T1041 Exfiltration Over C2 Channel`
- Brute Force -> `T1110 Brute Force`
- DNS C2 -> `T1071.004 DNS`

Interview explanation:

> MITRE mapping turns raw detections into a common security language. This helps analysts explain what adversary behavior the detection represents.

## 14. Explanation Engine

Main file:

```text
app/explanations/explanation_service.py
```

For anomalies, it explains:

- what happened
- why it was detected
- risk level
- suggested action

For threats, it explains:

- threat type
- severity
- supporting evidence
- MITRE mapping
- analyst action

Interview explanation:

> The explanation engine is deterministic Python in v1. I call it AI-style because it converts technical evidence into analyst-readable summaries. In production, I could add an LLM provider behind the same interface.

## 15. Demo Data

Main file:

```text
app/services/demo_data.py
```

The `Load Demo Data` button creates:

- normal web traffic
- HTTPS traffic
- DNS traffic
- VPN-like traffic
- gaming-like traffic
- C2 IOC match
- excessive DNS behavior
- port scan behavior
- SYN-heavy SSH behavior
- large outbound transfer
- unusual protocol usage

Interview explanation:

> I added deterministic demo data so the project can be evaluated without requiring live network permissions or external packet captures.

## 16. Detection Pipeline Service

Main file:

```text
app/services/pipeline.py
```

This service runs:

1. flow reconstruction
2. flow classification
3. anomaly detection
4. threat detection

It is reused by:

- PCAP upload
- live capture
- demo data loading
- manual pipeline button

Interview explanation:

> I extracted the pipeline into a service so all ingestion paths use the same processing logic.

## 17. Dashboard

Files:

```text
app/templates/
app/static/css/app.css
app/static/js/app.js
```

Pages:

- Dashboard
- Traffic
- Anomalies
- Threats
- Models
- Status

Dashboard widgets:

- packets captured
- active flows
- threat count
- anomaly count
- model accuracy
- active model

Charts:

- protocol distribution
- traffic timeline
- threat timeline
- anomaly trend

Interview explanation:

> The dashboard is server-rendered with Jinja2 and uses Chart.js for visualizations. This keeps the frontend small while still giving a SOC-style interface.

## 18. API Layer

Files:

```text
app/api/
```

Important endpoints:

- `POST /capture/start`
- `POST /capture/upload-pcap`
- `GET /packets`
- `GET /flows`
- `GET /anomalies`
- `GET /threats`
- `GET /models`
- `POST /models/train`
- `POST /models/train-anomaly`
- `GET /models/feature-importance`
- `POST /api/demo/load`
- `POST /api/demo/run-pipeline`
- `GET /api/dashboard/stats`

Interview explanation:

> The API layer is thin. It delegates actual work to services, capture modules, ML modules, and threat modules.

## 19. Synthetic PCAP Generator

Main file:

```text
scripts/generate_demo_pcap.py
```

Output:

```text
data/sample/demo_traffic.pcap
```

Purpose:

- Creates a deterministic PCAP from the same demo traffic scenario.
- Lets you test browser PCAP upload.
- Avoids needing a real capture file during interviews.

Interview explanation:

> The generator gives me a repeatable test artifact. I can upload the PCAP and show that the ingestion path works independently of the direct demo-data loader.

## 20. Tests

Files:

```text
tests/
```

Current tests cover:

- flow reconstruction
- feature extraction
- dataset normalization
- MITRE mapping
- dashboard stats API
- demo loader API
- feature importance API

Run:

```bash
pytest
```

Interview explanation:

> The tests focus on core behavior rather than UI snapshots. For production, I would expand coverage around PCAP parsing, rule logic, model training, and API edge cases.

## 21. What To Say About Limitations

Be honest. This makes you sound senior.

Say:

> This is a v1 interview project. It demonstrates the complete DPI analytics pipeline, but it intentionally avoids overengineering.

Current limitations:

- no authentication
- no RBAC
- no database migrations
- no background capture workers
- no bidirectional TCP stream reconstruction
- no SHAP yet
- no real public dataset normalization script yet
- SQLite is not ideal for high-volume production packet storage

Production improvements:

- PostgreSQL or ClickHouse for large flow storage
- auth and RBAC
- retention policies
- background workers
- scheduled threat-intel feed updates
- SHAP explainability
- better model monitoring
- stronger test coverage
- observability metrics

## 22. Short Technical Summary

Use this when asked for a crisp explanation:

> The system ingests packets from live capture or PCAP files, normalizes them into SQLite, reconstructs 5-tuple flows, extracts statistical and behavioral features, classifies traffic with supervised ML, detects anomalies with Isolation Forest and heuristics, identifies threats with rules and IOC matching, maps detections to MITRE ATT&CK, and displays everything in a FastAPI/Jinja2 dashboard.

