"""
Shared pytest fixtures for the DDoS Attack Map backend test suite.
"""

import os
import sys
import pytest

# Make sure the backend package is importable when running pytest from any cwd
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from database import AttackDatabase
from threat_classifier import ThreatClassifier


# ─── Database fixtures ────────────────────────────────────────────────────────

@pytest.fixture()
def db_path(tmp_path):
    """Return a temporary SQLite file path inside pytest's tmp_path."""
    return str(tmp_path / "test_attacks.db")


@pytest.fixture()
def db(db_path):
    """
    Create an AttackDatabase backed by a temporary SQLite file.
    The file is deleted after the test (tmp_path handles cleanup automatically,
    but we also explicitly remove it to release WAL files on Windows).
    """
    database = AttackDatabase(db_path=db_path)
    yield database
    # Close all thread-local connections before cleanup
    try:
        if hasattr(database._local, "conn") and database._local.conn:
            database._local.conn.close()
            database._local.conn = None
    except Exception:
        pass


@pytest.fixture()
def sample_attack():
    """
    Return a complete attack dict that matches every column in the
    ``attacks`` table — safe to pass directly to ``db.save_attack()``.
    """
    return {
        "timestamp": "2026-03-31T12:00:00",
        "source_ip": "45.33.32.156",
        "target_ip": "8.8.8.8",
        "source_lat": 37.3861,
        "source_lng": -122.0839,
        "source_country": "United States",
        "source_city": "Mountain View",
        "target_lat": 37.4056,
        "target_lng": -122.0775,
        "target_country": "United States",
        "target_city": "Mountain View",
        "attack_type": "SYN Flood",
        "severity": "high",
        "abuse_score": 85,
        "port": 80,
        "bandwidth_mbps": 1500.0,
        "protocol": "TCP",
        "source": "test",
    }


# ─── ML fixtures ─────────────────────────────────────────────────────────────

@pytest.fixture()
def classifier():
    """Return a ThreatClassifier instance (no models loaded — rules only)."""
    # Use a non-existent models dir so no joblib models are picked up
    return ThreatClassifier(models_dir="/nonexistent/models")
