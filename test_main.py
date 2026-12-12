import pytest
from main import calculate_risk_score, get_risk_level, load_config

def test_calculate_risk_score():
    assert calculate_risk_score(cvss=10, dns_count=10, ip_threat_level=1) == 10.0
    assert calculate_risk_score(cvss=0, dns_count=0, ip_threat_level=0) == 0.0

def test_get_risk_level():
    assert get_risk_level(9.0) == "Critical"
    assert get_risk_level(7.0) == "High"
    assert get_risk_level(4.0) == "Medium"
    assert get_risk_level(1.0) == "Low"

def test_load_config(tmp_path):
    config_file = tmp_path / "test_config.json"
    config_file.write_text('{"cvss_threshold": 8.0}')
    cfg = load_config(str(config_file))
    assert cfg["cvss_threshold"] == 8.0