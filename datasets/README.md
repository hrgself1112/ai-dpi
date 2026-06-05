# Public Cybersecurity Datasets

Phase 0 for the interview demo is to prepare real flow datasets before live deployment.

Recommended sources:

- `CICIDS2017`: flow-based intrusion detection data from the Canadian Institute for Cybersecurity.
- `UNSW-NB15`: normal and attack traffic from UNSW Canberra Cyber.
- `TON_IOT`: IoT, telemetry, and network security scenarios.

Place downloaded CSV files under:

```text
datasets/CICIDS2017/
datasets/UNSW-NB15/
datasets/TON_IOT/
```

The training command expects a prepared CSV with the feature columns used in
`app/features/extractor.py` and a `traffic_label` column. The loader also accepts
several common CICIDS-style column names and infers application labels from
destination ports when an application label is not present.

For a first demo run:

```bash
python -m app.ml.train
python -m app.ml.anomaly
```

