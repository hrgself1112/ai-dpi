# Installation Guide

## Requirements

- Python 3.12+
- libpcap permissions for live capture

## Setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Initialize Models

```bash
python -m app.ml.train
python -m app.ml.anomaly
```

## Run

```bash
uvicorn app.main:app --reload
```

## Verify

```bash
curl http://127.0.0.1:8000/api/dashboard/stats
curl http://127.0.0.1:8000/models/datasets
```

