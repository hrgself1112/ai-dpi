from app.ml.dataset_loader import infer_label_from_port, normalize_training_row


def test_infer_label_from_common_ports():
    assert infer_label_from_port(443) == "HTTPS"
    assert infer_label_from_port(53) == "DNS"
    assert infer_label_from_port(27015) == "Gaming"


def test_normalize_training_row_accepts_cicids_style_names():
    row = normalize_training_row(
        {
            " Destination Port": "443",
            " Flow Duration": "10",
            " Total Fwd Packets": "4",
            "Total Length of Fwd Packets": "4000",
            " Flow Packets/s": "0.4",
            " Protocol": "6",
        }
    )

    assert row["destination_port"] == 443
    assert row["protocol_tcp"] == 1
    assert row["traffic_label"] == "HTTPS"

