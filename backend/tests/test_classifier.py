"""
Tests for backend/threat_classifier.py — ThreatClassifier with rule-based
fallback (no scikit-learn models required to run this suite).
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from threat_classifier import ThreatClassifier, COUNTRY_RISK_SCORES


# All tests use the `classifier` fixture from conftest.py which initialises
# ThreatClassifier with a non-existent models_dir so it falls back to rules.


class TestPredictSeverity:
    """predict() must map abuse / report scores to the right severity."""

    def test_high_abuse_score_returns_critical_or_high(self, classifier):
        result = classifier.predict({
            "abuse_score": 95,
            "total_reports": 300,
            "country_code": "CN",
            "port": 80,
        })
        assert result["severity"] in ("critical", "high")

    def test_high_abuse_score_is_ddos(self, classifier):
        result = classifier.predict({
            "abuse_score": 95,
            "total_reports": 300,
            "country_code": "CN",
            "port": 80,
        })
        assert result["is_ddos"] is True

    def test_zero_scores_returns_low(self, classifier):
        result = classifier.predict({
            "abuse_score": 0,
            "total_reports": 0,
            "country_code": "GB",
            "port": 80,
        })
        assert result["severity"] == "low"

    def test_zero_scores_is_not_ddos(self, classifier):
        result = classifier.predict({
            "abuse_score": 0,
            "total_reports": 0,
            "country_code": "GB",
            "port": 80,
        })
        assert result["is_ddos"] is False

    def test_result_has_all_required_keys(self, classifier):
        result = classifier.predict({"abuse_score": 50, "total_reports": 20})
        required_keys = {"severity", "confidence", "is_ddos", "attack_type",
                         "risk_factors", "model_used"}
        assert required_keys.issubset(result.keys())

    def test_confidence_is_numeric(self, classifier):
        result = classifier.predict({"abuse_score": 50})
        assert isinstance(result["confidence"], (int, float))

    def test_confidence_bounded_0_to_100(self, classifier):
        result = classifier.predict({"abuse_score": 100, "total_reports": 1000})
        assert 0 <= result["confidence"] <= 100

    def test_medium_abuse_returns_medium_or_higher(self, classifier):
        result = classifier.predict({
            "abuse_score": 50,
            "total_reports": 50,
            "country_code": "US",
            "port": 80,
        })
        assert result["severity"] in ("medium", "high", "critical")


class TestPredictFlow:
    """predict_flow() must never crash and must return the expected structure."""

    def test_empty_dict_does_not_crash(self, classifier):
        result = classifier.predict_flow({})
        assert isinstance(result, dict)

    def test_empty_dict_returns_valid_keys(self, classifier):
        result = classifier.predict_flow({})
        assert "is_ddos" in result
        assert "severity" in result

    def test_arbitrary_features_do_not_crash(self, classifier):
        result = classifier.predict_flow({
            "Flow Duration": 120000,
            "Total Fwd Packets": 1500,
            "SYN Flag Count": 1450,
        })
        assert isinstance(result, dict)

    def test_returns_attack_type_key(self, classifier):
        result = classifier.predict_flow({"SYN Flag Count": 0})
        assert "attack_type" in result

    def test_model_used_key_present(self, classifier):
        result = classifier.predict_flow({})
        assert "model_used" in result


class TestScoreToSeverity:
    """_score_to_severity() threshold boundaries."""

    def test_score_80_is_critical(self, classifier):
        assert classifier._score_to_severity(80) == "critical"

    def test_score_100_is_critical(self, classifier):
        assert classifier._score_to_severity(100) == "critical"

    def test_score_60_is_high(self, classifier):
        assert classifier._score_to_severity(60) == "high"

    def test_score_79_is_high(self, classifier):
        assert classifier._score_to_severity(79) == "high"

    def test_score_30_is_medium(self, classifier):
        assert classifier._score_to_severity(30) == "medium"

    def test_score_59_is_medium(self, classifier):
        assert classifier._score_to_severity(59) == "medium"

    def test_score_0_is_low(self, classifier):
        assert classifier._score_to_severity(0) == "low"

    def test_score_29_is_low(self, classifier):
        assert classifier._score_to_severity(29) == "low"

    def test_score_negative_is_low(self, classifier):
        assert classifier._score_to_severity(-10) == "low"


class TestGetRiskFactors:
    """_get_risk_factors() must return a list of descriptive strings."""

    def test_returns_list(self, classifier):
        factors = classifier._get_risk_factors({
            "abuse_score": 85,
            "total_reports": 200,
            "country_code": "CN",
            "port": 53,
        })
        assert isinstance(factors, list)

    def test_high_abuse_score_produces_factor(self, classifier):
        factors = classifier._get_risk_factors({"abuse_score": 85})
        assert any("score" in f.lower() or "abuse" in f.lower() for f in factors)

    def test_many_reports_produces_factor(self, classifier):
        factors = classifier._get_risk_factors({"total_reports": 200})
        assert len(factors) >= 1

    def test_high_risk_country_produces_factor(self, classifier):
        factors = classifier._get_risk_factors({
            "abuse_score": 0,
            "total_reports": 0,
            "country_code": "CN",
        })
        assert any("CN" in f or "país" in f.lower() or "risco" in f.lower() for f in factors)

    def test_risky_port_produces_factor(self, classifier):
        factors = classifier._get_risk_factors({"port": 53})
        assert any("53" in f or "porta" in f.lower() or "port" in f.lower() for f in factors)

    def test_safe_features_return_empty_list(self, classifier):
        factors = classifier._get_risk_factors({
            "abuse_score": 5,
            "total_reports": 0,
            "country_code": "GB",
            "port": 443,
        })
        assert factors == []

    def test_factors_are_strings(self, classifier):
        factors = classifier._get_risk_factors({"abuse_score": 90, "total_reports": 150})
        for f in factors:
            assert isinstance(f, str)


class TestPredictRules:
    """_predict_rules() must return a dict with every mandatory key."""

    REQUIRED_KEYS = {"severity", "confidence", "is_ddos",
                     "attack_type", "risk_factors", "model_used"}

    def test_returns_all_required_keys(self, classifier):
        result = classifier._predict_rules({"abuse_score": 50})
        assert self.REQUIRED_KEYS.issubset(result.keys())

    def test_model_used_is_rules(self, classifier):
        result = classifier._predict_rules({"abuse_score": 50})
        assert result["model_used"] == "Rules"

    def test_risky_port_increases_score(self, classifier):
        low_risk = classifier._predict_rules({"abuse_score": 0, "port": 443})
        risky_port = classifier._predict_rules({"abuse_score": 0, "port": 53})
        assert risky_port["confidence"] > low_risk["confidence"]

    def test_high_abuse_triggers_ddos(self, classifier):
        # score = 100*0.4 + 20*0.5 + 30*0.2 = 40+10+6 = 56 >= 50 -> is_ddos
        result = classifier._predict_rules({
            "abuse_score": 100,
            "total_reports": 20,
            "country_code": "",
            "port": 80,
        })
        assert result["is_ddos"] is True


class TestGetModelInfo:
    """get_model_info() must return a well-structured info dict."""

    def test_returns_dict(self, classifier):
        info = classifier.get_model_info()
        assert isinstance(info, dict)

    def test_has_cic_binary_key(self, classifier):
        info = classifier.get_model_info()
        assert "cic_binary" in info

    def test_cic_binary_has_loaded_flag(self, classifier):
        info = classifier.get_model_info()
        assert "loaded" in info["cic_binary"]

    def test_cic_binary_not_loaded_without_model_files(self, classifier):
        info = classifier.get_model_info()
        assert info["cic_binary"]["loaded"] is False

    def test_has_ip_classifier_key(self, classifier):
        info = classifier.get_model_info()
        assert "ip_classifier" in info

    def test_has_fallback_key(self, classifier):
        info = classifier.get_model_info()
        assert "fallback" in info

    def test_cic_binary_accuracy_string(self, classifier):
        info = classifier.get_model_info()
        assert "99.65" in info["cic_binary"]["accuracy"]


class TestCountryRiskScoring:
    """Country risk table values should reflect known high-risk vs low-risk."""

    def test_cn_has_higher_risk_than_gb(self, classifier):
        assert COUNTRY_RISK_SCORES["CN"] > COUNTRY_RISK_SCORES["GB"]

    def test_ru_has_higher_risk_than_de(self, classifier):
        assert COUNTRY_RISK_SCORES["RU"] > COUNTRY_RISK_SCORES["DE"]

    def test_cn_risk_above_50(self, classifier):
        assert COUNTRY_RISK_SCORES["CN"] >= 50

    def test_gb_risk_below_30(self, classifier):
        assert COUNTRY_RISK_SCORES["GB"] < 30

    def test_unknown_country_gets_default_in_rules(self, classifier):
        """An unknown country code should not raise — rules use .get(code, 30)."""
        result = classifier._predict_rules({
            "abuse_score": 0,
            "total_reports": 0,
            "country_code": "ZZ",  # Not in the table
            "port": 80,
        })
        assert "severity" in result

    def test_predict_cn_scores_higher_than_gb(self, classifier):
        """End-to-end: identical abuse_score but different country."""
        cn_result = classifier.predict({
            "abuse_score": 30,
            "total_reports": 5,
            "country_code": "CN",
            "port": 80,
        })
        gb_result = classifier.predict({
            "abuse_score": 30,
            "total_reports": 5,
            "country_code": "GB",
            "port": 80,
        })
        assert cn_result["confidence"] >= gb_result["confidence"]
