# 2-Minute Interview Demo Script

Use this when an interviewer says, "Walk me through what you built."

## Opening

> I built an AI-powered Deep Packet Inspection platform as a monolithic FastAPI application. The goal was to show the full security analytics pipeline end to end without hiding the core ideas behind distributed infrastructure.

## Architecture

> The flow is: packet capture or PCAP upload, packet normalization, SQLite storage, 5-tuple flow reconstruction, feature extraction, ML classification, anomaly detection, threat rules, IOC matching, MITRE ATT&CK mapping, and a Bootstrap dashboard.

## Live Demo

> I’ll click `Load Demo Data`. This inserts realistic synthetic traffic: normal web and DNS traffic, a VPN-like flow, gaming traffic, an IOC match to a known C2 server, excessive DNS queries, port scan behavior, unusual TCP-to-DNS usage, and a large outbound transfer.

## Traffic

> On the Traffic page, packets are grouped into flows by source IP, destination IP, source port, destination port, and protocol. Each flow gets metrics like packet count, byte count, duration, packet rate, bytes per second, and average packet size.

## Machine Learning

> On the Models page, I train and compare Random Forest, SVM, and XGBoost when the local runtime supports it. The best classifier is selected by macro F1 score. I also expose feature importance, so the prediction is explainable instead of being just a black box.

## Detection

> The threat engine combines deterministic security rules and IOC matching. For example, port scans map to MITRE `T1046`, large outbound transfers map to `T1041`, and DNS-based C2 indicators map to `T1071.004`.

## Anomalies

> The anomaly engine uses Isolation Forest plus transparent security heuristics. It generates a 0-100 score, a risk level, an explanation of what happened, why it was detected, and a suggested analyst action.

## Closing

> I intentionally kept this as a readable monolith because the interview goal is to demonstrate engineering judgment, ML concepts, and security detection logic. If I were productionizing it, I would add auth, retention policies, dataset normalization pipelines, SHAP explainability, background capture workers, and observability.

## Backup One-Liner

> In short, this project shows how raw packets become enriched flows, flows become ML features, ML and rules produce detections, and detections become analyst-friendly explanations mapped to MITRE ATT&CK.

