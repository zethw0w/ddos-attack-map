"""
Tests for backend/database.py — AttackDatabase SQLite persistence layer.

All tests use a temporary SQLite file (via the `db` fixture in conftest.py)
so they never touch the real production database.
"""

import sys
import os
import csv
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from datetime import datetime, timedelta
from database import AttackDatabase


# ─── save_attack + search roundtrip ─────────────────────────────────────────

class TestSaveAndSearch:
    def test_save_returns_integer_id(self, db, sample_attack):
        row_id = db.save_attack(sample_attack)
        assert isinstance(row_id, int)
        assert row_id >= 1

    def test_saved_attack_can_be_found_by_search(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(country="United States")
        assert len(results) >= 1

    def test_search_by_attack_type(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(attack_type="SYN")
        assert any(r["attack_type"] == "SYN Flood" for r in results)

    def test_search_by_severity(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(severity="high")
        assert all(r["severity"] == "high" for r in results)

    def test_search_by_ip(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.get_by_ip("45.33.32.156")
        assert len(results) >= 1
        assert results[0]["source_ip"] == "45.33.32.156"

    def test_search_no_filters_returns_all(self, db, sample_attack):
        db.save_attack(sample_attack)
        db.save_attack({**sample_attack, "source_ip": "1.2.3.4"})
        results = db.search()
        assert len(results) >= 2

    def test_roundtrip_preserves_source_ip(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.get_by_ip(sample_attack["source_ip"])
        assert results[0]["source_ip"] == sample_attack["source_ip"]

    def test_roundtrip_preserves_attack_type(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(attack_type="SYN Flood")
        assert results[0]["attack_type"] == "SYN Flood"

    def test_roundtrip_preserves_severity(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(severity="high")
        assert results[0]["severity"] == "high"

    def test_roundtrip_preserves_abuse_score(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(severity="high")
        assert results[0]["abuse_score"] == 85

    def test_search_with_text_query(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(query="45.33")
        assert len(results) >= 1

    def test_search_with_date_range(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.search(
            start="2026-03-31T00:00:00",
            end="2026-03-31T23:59:59",
        )
        assert len(results) >= 1

    def test_search_limit_respected(self, db, sample_attack):
        for i in range(10):
            db.save_attack({**sample_attack, "source_ip": f"10.0.0.{i}"})
        results = db.search(limit=3)
        assert len(results) <= 3


# ─── get_stats ────────────────────────────────────────────────────────────────

class TestGetStats:
    def test_empty_db_total_is_zero(self, db):
        stats = db.get_stats()
        assert stats["total_attacks"] == 0

    def test_stats_has_total_attacks_key(self, db):
        stats = db.get_stats()
        assert "total_attacks" in stats

    def test_stats_has_unique_ips_key(self, db):
        stats = db.get_stats()
        assert "unique_ips" in stats

    def test_stats_has_attacks_today_key(self, db):
        stats = db.get_stats()
        assert "attacks_today" in stats

    def test_stats_has_attacks_last_hour_key(self, db):
        stats = db.get_stats()
        assert "attacks_last_hour" in stats

    def test_total_increases_after_insert(self, db, sample_attack):
        before = db.get_stats()["total_attacks"]
        db.save_attack(sample_attack)
        after = db.get_stats()["total_attacks"]
        assert after == before + 1

    def test_unique_ips_counts_distinct(self, db, sample_attack):
        db.save_attack(sample_attack)
        db.save_attack(sample_attack)  # same IP twice
        stats = db.get_stats()
        assert stats["unique_ips"] == 1

    def test_two_unique_ips_are_counted(self, db, sample_attack):
        db.save_attack(sample_attack)
        db.save_attack({**sample_attack, "source_ip": "1.2.3.4"})
        stats = db.get_stats()
        assert stats["unique_ips"] == 2


# ─── get_top_source_ips ──────────────────────────────────────────────────────

class TestTopSourceIps:
    def test_empty_db_returns_empty_list(self, db):
        result = db.get_top_source_ips()
        assert result == []

    def test_returns_list(self, db, sample_attack):
        db.save_attack(sample_attack)
        result = db.get_top_source_ips()
        assert isinstance(result, list)

    def test_has_source_ip_key(self, db, sample_attack):
        db.save_attack(sample_attack)
        result = db.get_top_source_ips()
        assert "source_ip" in result[0]

    def test_has_total_key(self, db, sample_attack):
        db.save_attack(sample_attack)
        result = db.get_top_source_ips()
        assert "total" in result[0]

    def test_most_frequent_ip_is_first(self, db, sample_attack):
        # Insert IP A once and IP B three times
        db.save_attack({**sample_attack, "source_ip": "1.1.1.1"})
        for _ in range(3):
            db.save_attack({**sample_attack, "source_ip": "2.2.2.2"})
        result = db.get_top_source_ips()
        assert result[0]["source_ip"] == "2.2.2.2"

    def test_limit_respected(self, db, sample_attack):
        for i in range(5):
            db.save_attack({**sample_attack, "source_ip": f"10.0.0.{i}"})
        result = db.get_top_source_ips(limit=2)
        assert len(result) <= 2


# ─── cleanup ─────────────────────────────────────────────────────────────────

class TestCleanup:
    def test_cleanup_removes_old_records(self, db, sample_attack):
        old_ts = (datetime.utcnow() - timedelta(days=31)).isoformat()
        db.save_attack({**sample_attack, "timestamp": old_ts})
        deleted = db.cleanup(days=30)
        assert deleted >= 1

    def test_cleanup_leaves_recent_records(self, db, sample_attack):
        db.save_attack(sample_attack)  # timestamp is 2026-03-31 (recent)
        # cleanup with 1 day window — record is exactly on boundary but recent
        db.cleanup(days=30)
        stats = db.get_stats()
        assert stats["total_attacks"] >= 1

    def test_cleanup_returns_int(self, db, sample_attack):
        deleted = db.cleanup(days=30)
        assert isinstance(deleted, int)

    def test_cleanup_empty_db_returns_zero(self, db):
        deleted = db.cleanup(days=30)
        assert deleted == 0

    def test_cleanup_only_old_records_are_removed(self, db, sample_attack):
        old_ts = (datetime.utcnow() - timedelta(days=60)).isoformat()
        db.save_attack({**sample_attack, "timestamp": old_ts, "source_ip": "9.9.9.9"})
        db.save_attack(sample_attack)  # recent
        db.cleanup(days=30)
        stats = db.get_stats()
        # Only the recent one should remain
        assert stats["total_attacks"] == 1


# ─── export_csv ──────────────────────────────────────────────────────────────

class TestExportCsv:
    def test_export_creates_file(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        result = db.export_csv(filepath)
        assert result is not None
        assert os.path.exists(filepath)

    def test_export_returns_filepath(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        result = db.export_csv(filepath)
        assert result == filepath

    def test_export_has_header_row(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        db.export_csv(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader)
        assert len(header) > 0
        # Headers should be column names (strings)
        assert all(isinstance(h, str) and h for h in header)

    def test_export_header_contains_source_ip(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        db.export_csv(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            header = f.readline()
        assert "source_ip" in header

    def test_export_data_row_present(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        db.export_csv(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            rows = list(csv.reader(f))
        # At least header + 1 data row
        assert len(rows) >= 2

    def test_export_empty_db_returns_none(self, db, tmp_path):
        filepath = str(tmp_path / "empty_export.csv")
        result = db.export_csv(filepath)
        assert result is None

    def test_export_raw_data_column_excluded(self, db, sample_attack, tmp_path):
        db.save_attack(sample_attack)
        filepath = str(tmp_path / "export.csv")
        db.export_csv(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            header = f.readline()
        # raw_data is intentionally excluded from CSV export
        assert "raw_data" not in header


# ─── get_db_size ─────────────────────────────────────────────────────────────

class TestGetDbSize:
    def test_returns_string(self, db):
        size = db.get_db_size()
        assert isinstance(size, str)

    def test_contains_unit_suffix(self, db):
        size = db.get_db_size()
        assert any(unit in size for unit in ("B", "KB", "MB", "GB"))

    def test_size_increases_after_inserts(self, db, sample_attack):
        initial_raw = os.path.getsize(db.db_path)
        for _ in range(50):
            db.save_attack(sample_attack)
        new_raw = os.path.getsize(db.db_path)
        assert new_raw >= initial_raw


# ─── Duplicate inserts ────────────────────────────────────────────────────────

class TestDuplicateInserts:
    def test_duplicate_does_not_raise(self, db, sample_attack):
        """The attacks table has no UNIQUE constraint so duplicates are allowed."""
        db.save_attack(sample_attack)
        db.save_attack(sample_attack)  # should not raise

    def test_duplicate_increments_count(self, db, sample_attack):
        db.save_attack(sample_attack)
        db.save_attack(sample_attack)
        stats = db.get_stats()
        assert stats["total_attacks"] == 2

    def test_batch_insert_multiple_same_attack(self, db, sample_attack):
        count = db.save_attacks_batch([sample_attack, sample_attack, sample_attack])
        assert count == 3


# ─── Empty database queries ──────────────────────────────────────────────────

class TestEmptyDatabaseQueries:
    def test_get_recent_returns_empty_list(self, db):
        assert db.get_recent() == []

    def test_get_by_ip_returns_empty_list(self, db):
        assert db.get_by_ip("1.2.3.4") == []

    def test_get_by_country_returns_empty_list(self, db):
        assert db.get_by_country("China") == []

    def test_get_by_type_returns_empty_list(self, db):
        assert db.get_by_type("SYN Flood") == []

    def test_search_returns_empty_list(self, db):
        assert db.search(country="Brazil") == []

    def test_get_top_countries_returns_empty_list(self, db):
        assert db.get_top_countries() == []

    def test_get_top_attack_types_returns_empty_list(self, db):
        assert db.get_top_attack_types() == []

    def test_get_severity_distribution_returns_empty_list(self, db):
        assert db.get_severity_distribution() == []

    def test_get_timeline_returns_empty_list(self, db):
        assert db.get_timeline() == []

    def test_get_stats_zeros(self, db):
        stats = db.get_stats()
        assert stats["total_attacks"] == 0
        assert stats["unique_ips"] == 0


# ─── get_by_period ────────────────────────────────────────────────────────────

class TestGetByPeriod:
    def test_returns_attacks_within_period(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.get_by_period(
            start="2026-03-31T00:00:00",
            end="2026-03-31T23:59:59",
        )
        assert len(results) >= 1

    def test_excludes_attacks_outside_period(self, db, sample_attack):
        db.save_attack(sample_attack)
        results = db.get_by_period(
            start="2025-01-01T00:00:00",
            end="2025-01-02T00:00:00",
        )
        assert len(results) == 0
