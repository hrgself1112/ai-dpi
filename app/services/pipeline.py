from app.flows.flow_engine import reconstruct_flows
from app.ml.anomaly import detect_anomalies
from app.ml.classifier import classify_stored_flows
from app.threats.engine import detect_threats


def run_detection_pipeline() -> dict:
    flows = reconstruct_flows()
    classified = classify_stored_flows()
    anomalies = detect_anomalies()
    threats = detect_threats()
    return {
        "flows_rebuilt": flows,
        "flows_classified": classified,
        "anomalies_created": anomalies,
        "threats_created": threats,
    }

