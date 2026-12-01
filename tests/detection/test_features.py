from src.detection.features import MODEL_FEATURES, model_frame


def test_model_frame_preserves_training_contract_and_coerces_values() -> None:
    frame = model_frame(
        {
            "dst_port": "443",
            "packet_size": 512,
            "send_rate": 12,
            "syn": True,
            "ack": False,
        }
    )

    assert tuple(frame.columns) == MODEL_FEATURES
    assert frame.iloc[0].to_dict() == {
        "dst_port": 443.0,
        "packet_size": 512.0,
        "send_rate": 12.0,
        "syn": 1.0,
        "ack": 0.0,
    }
