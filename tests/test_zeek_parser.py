from netids.zeek_parser import parse_zeek_records
from netids.features import normalize_label


def test_zeek_parser_extracts_features_and_rate():
    records = [
        {"ts": 10, "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2", "id.resp_p": 443, "proto": "tcp", "duration": 1.0, "orig_bytes": 10, "resp_bytes": 20, "orig_pkts": 2, "resp_pkts": 3},
        {"ts": 11, "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.3", "id.resp_p": 22, "proto": "tcp", "duration": 0.2, "orig_bytes": 5, "resp_bytes": 0, "orig_pkts": 1, "resp_pkts": 0},
    ]
    frame = parse_zeek_records(records)
    assert len(frame) == 2
    assert frame.iloc[0]["proto_num"] == 6
    assert frame.iloc[1]["src_conn_rate"] == 2


def test_label_normalization():
    assert normalize_label("BENIGN") == "BENIGN"
    assert normalize_label("PortScan") == "SUSPICIOUS"
