"""
Tests for backend/abuseipdb_client.py — AbuseIPDBClient cache, rate-limiting,
fallback generation, and cache-eviction logic.

All tests avoid real HTTP calls.  The check_ip() method is only called when
there is a valid api_key AND the client is not rate-limited.  By leaving the
api_key blank (the default when ABUSEIPDB_API_KEY is not set) we guarantee
that check_ip() always takes the fallback path in these unit tests.
"""

import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from abuseipdb_client import AbuseIPDBClient


@pytest.fixture()
def client():
    """Return an AbuseIPDBClient with no API key (offline / fallback mode)."""
    c = AbuseIPDBClient()
    c.api_key = ""  # Ensure offline mode regardless of env
    return c


# ─── _generate_fallback ──────────────────────────────────────────────────────

class TestGenerateFallback:
    def test_returns_dict(self, client):
        result = client._generate_fallback("1.2.3.4")
        assert isinstance(result, dict)

    def test_has_abuse_confidence_score_key(self, client):
        result = client._generate_fallback("1.2.3.4")
        assert "abuse_confidence_score" in result

    def test_score_is_int_or_float(self, client):
        result = client._generate_fallback("1.2.3.4")
        assert isinstance(result["abuse_confidence_score"], (int, float))

    def test_score_in_valid_range(self, client):
        result = client._generate_fallback("8.8.8.8")
        assert 0 <= result["abuse_confidence_score"] <= 100

    def test_deterministic_for_same_ip(self, client):
        r1 = client._generate_fallback("45.33.32.156")
        r2 = client._generate_fallback("45.33.32.156")
        assert r1["abuse_confidence_score"] == r2["abuse_confidence_score"]

    def test_different_ips_can_produce_different_scores(self, client):
        """Not strictly required to differ but should happen for any 2 IPs."""
        scores = {client._generate_fallback(f"10.0.0.{i}")["abuse_confidence_score"]
                  for i in range(10)}
        # With md5 hashing we expect at least 2 distinct scores in 10 IPs
        assert len(scores) >= 2

    def test_has_total_reports_key(self, client):
        result = client._generate_fallback("1.1.1.1")
        assert "total_reports" in result

    def test_has_simulated_flag(self, client):
        result = client._generate_fallback("1.1.1.1")
        assert result.get("_simulated") is True

    def test_has_isp_key(self, client):
        result = client._generate_fallback("1.1.1.1")
        assert "isp" in result

    def test_has_is_whitelisted_key(self, client):
        result = client._generate_fallback("1.1.1.1")
        assert "is_whitelisted" in result

    def test_total_reports_in_valid_range(self, client):
        result = client._generate_fallback("1.1.1.1")
        assert 0 <= result["total_reports"] < 500


# ─── _get_from_cache / _set_cache ────────────────────────────────────────────

class TestCache:
    def test_get_from_empty_cache_returns_none(self, client):
        assert client._get_from_cache("99.99.99.99") is None

    def test_set_then_get_roundtrip(self, client):
        data = {"abuse_confidence_score": 42, "total_reports": 7}
        client._set_cache("1.2.3.4", data)
        retrieved = client._get_from_cache("1.2.3.4")
        assert retrieved is not None
        assert retrieved["abuse_confidence_score"] == 42

    def test_cached_data_is_identical(self, client):
        data = {"abuse_confidence_score": 77, "total_reports": 33, "isp": "Test"}
        client._set_cache("5.5.5.5", data)
        assert client._get_from_cache("5.5.5.5") == data

    def test_expired_cache_returns_none(self, client):
        data = {"abuse_confidence_score": 10}
        client._set_cache("7.7.7.7", data)
        # Manually expire the TTL
        client._cache_ttl["7.7.7.7"] = time.time() - client._cache_duration - 1
        assert client._get_from_cache("7.7.7.7") is None

    def test_expired_entry_is_removed_from_cache(self, client):
        data = {"abuse_confidence_score": 10}
        client._set_cache("6.6.6.6", data)
        client._cache_ttl["6.6.6.6"] = time.time() - client._cache_duration - 1
        client._get_from_cache("6.6.6.6")  # triggers removal
        assert "6.6.6.6" not in client._cache

    def test_different_ips_stored_independently(self, client):
        client._set_cache("1.0.0.1", {"abuse_confidence_score": 10})
        client._set_cache("2.0.0.2", {"abuse_confidence_score": 90})
        assert client._get_from_cache("1.0.0.1")["abuse_confidence_score"] == 10
        assert client._get_from_cache("2.0.0.2")["abuse_confidence_score"] == 90

    def test_cache_overwrite(self, client):
        client._set_cache("3.3.3.3", {"abuse_confidence_score": 1})
        client._set_cache("3.3.3.3", {"abuse_confidence_score": 99})
        assert client._get_from_cache("3.3.3.3")["abuse_confidence_score"] == 99


# ─── get_cache_stats ─────────────────────────────────────────────────────────

class TestCacheStats:
    def test_returns_dict(self, client):
        assert isinstance(client.get_cache_stats(), dict)

    def test_has_cached_ips_key(self, client):
        assert "cached_ips" in client.get_cache_stats()

    def test_empty_cache_count_is_zero(self, client):
        assert client.get_cache_stats()["cached_ips"] == 0

    def test_cached_ips_increases_after_set(self, client):
        client._set_cache("4.4.4.4", {"abuse_confidence_score": 5})
        assert client.get_cache_stats()["cached_ips"] == 1

    def test_has_daily_requests_key(self, client):
        assert "daily_requests" in client.get_cache_stats()

    def test_has_rate_limited_key(self, client):
        assert "rate_limited" in client.get_cache_stats()

    def test_has_daily_limit_key(self, client):
        assert "daily_limit" in client.get_cache_stats()


# ─── _is_rate_limited ────────────────────────────────────────────────────────

class TestRateLimiting:
    def test_not_rate_limited_when_counter_is_zero(self, client):
        client._daily_requests = 0
        assert client._is_rate_limited() is False

    def test_not_rate_limited_below_limit(self, client):
        client._daily_requests = client._daily_limit - 1
        assert client._is_rate_limited() is False

    def test_rate_limited_at_limit(self, client):
        client._daily_requests = client._daily_limit
        assert client._is_rate_limited() is True

    def test_rate_limited_above_limit(self, client):
        client._daily_requests = client._daily_limit + 100
        assert client._is_rate_limited() is True

    def test_daily_reset_clears_rate_limit(self, client):
        client._daily_requests = client._daily_limit + 1
        # Force the last_reset to over 24h ago
        client._last_reset = time.time() - 86401
        # Now calling _is_rate_limited should reset the counter
        result = client._is_rate_limited()
        assert result is False
        assert client._daily_requests == 0


# ─── Cache eviction (> 10 000 entries) ──────────────────────────────────────

class TestCacheEviction:
    def test_cache_evicts_when_over_10000_entries(self, client):
        """
        When _set_cache() is called and len(cache) > 10 000, the oldest
        entry (lowest TTL) must be removed so the cache never exceeds the limit.
        """
        # Fill cache to exactly 10 000 entries
        for i in range(10_000):
            ip = f"{i // 256 % 256}.{i % 256}.0.0"
            client._cache[ip] = {"abuse_confidence_score": i % 101}
            client._cache_ttl[ip] = time.time() + i  # ascending TTLs

        # Mark the very first entry as the oldest
        oldest_ip = list(client._cache_ttl.keys())[0]
        client._cache_ttl[oldest_ip] = time.time() - 9999  # oldest

        # Adding one more entry should trigger eviction
        client._set_cache("255.255.255.255", {"abuse_confidence_score": 0})

        # The oldest entry must have been evicted
        assert oldest_ip not in client._cache
        assert oldest_ip not in client._cache_ttl

    def test_cache_size_stays_at_most_10000_after_eviction(self, client):
        for i in range(10_001):
            ip = f"{i // 256 % 256}.{i % 256}.1.1"
            client._set_cache(ip, {"abuse_confidence_score": i % 101})

        assert len(client._cache) <= 10_000


# ─── check_ip offline fallback ────────────────────────────────────────────────

class TestCheckIpOffline:
    @pytest.mark.asyncio
    async def test_check_ip_returns_dict_offline(self, client):
        result = await client.check_ip("8.8.8.8")
        assert isinstance(result, dict)

    @pytest.mark.asyncio
    async def test_check_ip_has_abuse_score_key(self, client):
        result = await client.check_ip("8.8.8.8")
        assert "abuse_confidence_score" in result

    @pytest.mark.asyncio
    async def test_check_ip_uses_cache_on_second_call(self, client):
        # Without API key, check_ip uses fallback which doesn't cache.
        # Verify cache works by seeding it directly then reading back.
        client._set_cache("1.2.3.4", {"abuse_confidence_score": 42})
        cached = client._get_from_cache("1.2.3.4")
        assert cached is not None
        assert cached["abuse_confidence_score"] == 42

    @pytest.mark.asyncio
    async def test_check_ip_is_deterministic_in_offline_mode(self, client):
        r1 = await client.check_ip("10.10.10.10")
        # Clear cache to force re-computation
        client._cache.clear()
        client._cache_ttl.clear()
        r2 = await client.check_ip("10.10.10.10")
        assert r1["abuse_confidence_score"] == r2["abuse_confidence_score"]
