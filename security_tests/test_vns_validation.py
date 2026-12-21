import pytest

from backend.services.vns import FlowDirection, VirtualNetworkSensor


@pytest.fixture
def sensor(monkeypatch):
    monkeypatch.setattr(VirtualNetworkSensor, "_instance", None)
    return VirtualNetworkSensor()


def test_vns_classifies_ipv6_and_does_not_call_bad_inputs_lateral(sensor):
    assert sensor._get_zone("fd00::1") == "internal"
    assert sensor._get_zone("2001:4860:4860::8888") == "external"
    assert sensor._get_zone("not-an-ip") == "unknown"
    assert sensor._get_direction("not-an-ip", "10.0.0.2") == FlowDirection.UNKNOWN


def test_record_flow_rejects_invalid_address_and_port(sensor):
    with pytest.raises(ValueError, match="valid IP"):
        sensor.record_flow("bad", 123, "8.8.8.8", 443)
    with pytest.raises(ValueError, match="src_port"):
        sensor.record_flow("10.0.0.1", 70000, "8.8.8.8", 443)


def test_dns_canary_matching_obeys_label_boundaries(sensor):
    sensor.add_canary_domain("canary.example")
    near_miss = sensor.record_dns_query("10.0.0.2", "notcanary.example")
    match = sensor.record_dns_query("10.0.0.2", "sub.canary.example")
    assert not any("Canary domain" in item for item in near_miss.threat_indicators)
    assert any("Canary domain" in item for item in match.threat_indicators)
