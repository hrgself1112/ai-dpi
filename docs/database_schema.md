# Database Schema

## packets

Stores normalized packet metadata from live capture or PCAP ingestion.

- timestamp
- interface
- source_ip
- destination_ip
- source_port
- destination_port
- protocol
- packet_length
- tcp_flags
- ttl
- dns_query
- raw_summary

## flows

Stores reconstructed 5-tuple flows.

- flow_key
- source/destination IP and port
- protocol
- start/end time
- duration
- total packets
- total bytes
- average packet size
- packets per second
- bytes per second
- predicted label
- classification confidence

## anomalies

Stores Isolation Forest and heuristic anomaly detections.

- flow_id
- anomaly_type
- anomaly_score
- detector_name
- risk_level
- explanation
- suggested_action
- fingerprint

## threats

Stores rule and IOC detections.

- flow_id
- threat_type
- severity
- rule_name
- MITRE technique/name
- evidence
- explanation
- fingerprint

## indicators

Stores threat-intelligence indicators.

- indicator_type
- indicator_value
- threat_type
- confidence
- source
- description

## models

Stores training-run metadata.

- name
- model_type
- algorithm
- artifact_path
- accuracy
- precision
- recall
- F1
- confusion matrix JSON
- feature importance JSON
- active flag
- trained_at

## system_metrics

Reserved for lightweight operational metrics.

