"""
Tests for backend/main.py — FastAPI routes, helper functions, and the
attack-processing pipeline.

The TestClient runs the ASGI app in-process (no real network calls) and
background asyncio tasks are NOT started by the TestClient, so we don't need
to worry about the Cloudflare or cleanup tasks running during tests.
"""

import sys
import os

# Ensure backend package is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

# Patch heavyweight external dependencies BEFORE importing main so that
# module-level instantiation (AbuseIPDBClient, GeoLocator, etc.) doesn't
# require real credentials or GeoLite2 databases.
_mock_geo = MagicMock()
_mock_geo.locate.return_value = {
    "latitude": 37.38,
    "longitude": -122.08,
    "country": "United States",
    "country_code": "US",
    "city": "Mountain View",
}

_mock_abuse = MagicMock()
_mock_abuse.check_ip = AsyncMock(return_value={
    "abuse_confidence_score": 50,
    "total_reports": 10,
    "isp": "Test ISP",
    "country_code": "US",
})

_mock_cloudflare = MagicMock()
_mock_cloudflare.fetch_latest_attacks = AsyncMock(return_value=[])

with patch("abuseipdb_client.AbuseIPDBClient", return_value=_mock_abuse), \
     patch("geolocation.GeoLocator", return_value=_mock_geo), \
     patch("cloudflare_radar.CloudflareRadar", return_value=_mock_cloudflare):
    from main import app, is_valid_ip


client = TestClient(app, raise_server_exceptions=True)


# ─── Root / HTML ──────────────────────────────────────────────────────────────

class TestRoot:
    def test_root_returns_200(self):
        response = client.get("/")
        assert response.status_code == 200

    def test_root_returns_html(self):
        response = client.get("/")
        assert "text/html" in response.headers["content-type"]

    def test_root_html_contains_title(self):
        response = client.get("/")
        assert "DDoS" in response.text


# ─── /api/stats ───────────────────────────────────────────────────────────────

class TestStats:
    def test_stats_returns_200(self):
        response = client.get("/api/stats")
        assert response.status_code == 200

    def test_stats_has_status_online(self):
        response = client.get("/api/stats")
        data = response.json()
        assert data["status"] == "online"

    def test_stats_has_version(self):
        response = client.get("/api/stats")
        data = response.json()
        assert "version" in data

    def test_stats_has_database_key(self):
        response = client.get("/api/stats")
        data = response.json()
        assert "database" in data

    def test_stats_has_realtime_key(self):
        response = client.get("/api/stats")
        data = response.json()
        assert "realtime" in data


# ─── /api/attacks/recent ─────────────────────────────────────────────────────

class TestRecentAttacks:
    def test_recent_returns_200(self):
        response = client.get("/api/attacks/recent")
        assert response.status_code == 200

    def test_recent_has_attacks_key(self):
        response = client.get("/api/attacks/recent")
        data = response.json()
        assert "attacks" in data

    def test_recent_attacks_is_list(self):
        response = client.get("/api/attacks/recent")
        data = response.json()
        assert isinstance(data["attacks"], list)

    def test_recent_has_total_key(self):
        response = client.get("/api/attacks/recent")
        data = response.json()
        assert "total" in data

    def test_recent_limit_param_respected(self):
        response = client.get("/api/attacks/recent?limit=5")
        assert response.status_code == 200


# ─── /api/attacks/by-country/{code} ─────────────────────────────────────────

class TestAttacksByCountry:
    def test_by_country_returns_200(self):
        response = client.get("/api/attacks/by-country/US")
        assert response.status_code == 200

    def test_by_country_has_country_field(self):
        response = client.get("/api/attacks/by-country/US")
        data = response.json()
        assert "country" in data

    def test_by_country_country_value_matches(self):
        response = client.get("/api/attacks/by-country/US")
        data = response.json()
        assert data["country"] == "US"

    def test_by_country_has_attacks_list(self):
        response = client.get("/api/attacks/by-country/CN")
        data = response.json()
        assert "attacks" in data
        assert isinstance(data["attacks"], list)

    def test_by_country_has_count(self):
        response = client.get("/api/attacks/by-country/DE")
        data = response.json()
        assert "count" in data


# ─── /api/attacks/report ─────────────────────────────────────────────────────

class TestReportAttack:
    def test_report_valid_attack_returns_ok(self):
        payload = {
            "source_ip": "45.33.32.156",
            "target_ip": "8.8.8.8",
            "attack_type": "SYN Flood",
            "port": 80,
            "protocol": "TCP",
            "bandwidth_gbps": 1.5,
        }
        response = client.post("/api/attacks/report", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"

    def test_report_returns_attack_id(self):
        payload = {
            "source_ip": "192.168.1.1",
            "target_ip": "10.0.0.1",
            "attack_type": "UDP Flood",
        }
        response = client.post("/api/attacks/report", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert "attack_id" in data

    def test_report_missing_source_ip_still_returns_200(self):
        """Pipeline should sanitize invalid IPs gracefully — never 500."""
        payload = {
            "attack_type": "ICMP Flood",
            "port": 0,
        }
        response = client.post("/api/attacks/report", json=payload)
        assert response.status_code == 200

    def test_report_empty_payload_returns_200(self):
        """Even an empty dict should not crash the endpoint."""
        response = client.post("/api/attacks/report", json={})
        assert response.status_code == 200

    def test_report_invalid_ip_is_sanitized(self):
        payload = {"source_ip": "999.999.999.999", "attack_type": "SYN Flood"}
        response = client.post("/api/attacks/report", json=payload)
        assert response.status_code == 200


# ─── /api/db/stats ────────────────────────────────────────────────────────────

class TestDbStats:
    def test_db_stats_returns_200(self):
        response = client.get("/api/db/stats")
        assert response.status_code == 200

    def test_db_stats_has_overview_key(self):
        response = client.get("/api/db/stats")
        data = response.json()
        assert "overview" in data

    def test_db_stats_overview_has_total_attacks(self):
        response = client.get("/api/db/stats")
        data = response.json()
        assert "total_attacks" in data["overview"]

    def test_db_stats_has_top_ips(self):
        response = client.get("/api/db/stats")
        data = response.json()
        assert "top_ips" in data

    def test_db_stats_has_severity_distribution(self):
        response = client.get("/api/db/stats")
        data = response.json()
        assert "severity_distribution" in data


# ─── /api/ml/info ─────────────────────────────────────────────────────────────

class TestMlInfo:
    def test_ml_info_returns_200(self):
        response = client.get("/api/ml/info")
        assert response.status_code == 200

    def test_ml_info_has_cic_binary_key(self):
        response = client.get("/api/ml/info")
        data = response.json()
        assert "cic_binary" in data

    def test_ml_info_cic_binary_has_loaded_flag(self):
        response = client.get("/api/ml/info")
        data = response.json()
        assert "loaded" in data["cic_binary"]

    def test_ml_info_has_fallback_key(self):
        response = client.get("/api/ml/info")
        data = response.json()
        assert "fallback" in data


# ─── is_valid_ip() ────────────────────────────────────────────────────────────

class TestIsValidIp:
    def test_valid_ipv4_returns_true(self):
        assert is_valid_ip("8.8.8.8") is True

    def test_valid_ipv4_private_returns_true(self):
        assert is_valid_ip("192.168.1.1") is True

    def test_valid_ipv6_returns_true(self):
        assert is_valid_ip("2001:db8::1") is True

    def test_invalid_ipv4_too_high_octet(self):
        assert is_valid_ip("999.999.999.999") is False

    def test_invalid_partial_ip(self):
        assert is_valid_ip("1.2.3") is False

    def test_empty_string_returns_false(self):
        assert is_valid_ip("") is False

    def test_none_like_empty_returns_false(self):
        # The function checks `if not ip` so any falsy string is False
        assert is_valid_ip("   "[:0]) is False

    def test_hostname_is_invalid(self):
        assert is_valid_ip("example.com") is False

    def test_loopback_is_valid(self):
        assert is_valid_ip("127.0.0.1") is True

    def test_zero_ip_is_valid(self):
        assert is_valid_ip("0.0.0.0") is True


# ─── MITRE mapping helper ────────────────────────────────────────────────────

class TestMitreMapping:
    def test_syn_flood_maps_to_t1498(self):
        from main import get_mitre_mapping
        mitre = get_mitre_mapping("SYN Flood")
        assert mitre["id"] == "T1498.001"

    def test_unknown_type_returns_default(self):
        from main import get_mitre_mapping
        mitre = get_mitre_mapping("FooBarAttack")
        assert mitre["id"] == "T1498"

    def test_empty_type_returns_default(self):
        from main import get_mitre_mapping
        mitre = get_mitre_mapping("")
        assert mitre["id"] == "T1498"

    def test_ssh_brute_force_tactic(self):
        from main import get_mitre_mapping
        mitre = get_mitre_mapping("SSH Brute Force")
        assert mitre["tactic"] == "Credential Access"
