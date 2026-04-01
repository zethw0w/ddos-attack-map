"""
=============================================================================
  MÓDULO: Classificador de Ameaças (Machine Learning)
=============================================================================
  Três camadas de classificação:

  1. CIC-DDoS2019 Models (dataset real, 431k flows, 77 features)
     - Binário:      BENIGN vs DDoS      → 99.65% accuracy
     - Multi-classe: 11 tipos de ataque  → 94.03% accuracy
     Usado quando: dados de tráfego de rede disponíveis (sniffer/pcap)

  2. IP Classifier (AbuseIPDB features)
     - GradientBoosting com abuse_score, total_reports, country, port
     Usado quando: dados de API (Cloudflare, AbuseIPDB, honeypot)

  3. Regras heurísticas (fallback)
     - Pontuação ponderada sem ML
     Usado quando: nenhum modelo disponível
=============================================================================
"""

import os
import logging
from typing import Dict, Optional

logger = logging.getLogger("threat-classifier")

try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.preprocessing import LabelEncoder, StandardScaler
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("scikit-learn não instalado. Usando classificação por regras.")


COUNTRY_RISK_SCORES = {
    "CN": 70, "RU": 65, "US": 30, "BR": 40, "IN": 45,
    "KR": 35, "UA": 55, "IR": 60, "ID": 50, "VN": 55,
    "TH": 45, "DE": 20, "NL": 25, "GB": 15, "FR": 20,
    "JP": 15, "SG": 20, "AU": 15, "CA": 15, "TR": 45,
    "NG": 55, "ZA": 40, "AE": 25, "PH": 45, "PK": 50,
    "BD": 50, "EG": 45, "AR": 35, "MX": 40, "CO": 40,
}


class ThreatClassifier:
    """
    Classificador de ameaças com 3 camadas:
      1. CIC-DDoS2019 (tráfego de rede real)
      2. IP Classifier (AbuseIPDB features)
      3. Regras heurísticas (fallback)
    """

    def __init__(self, models_dir: str = "models"):
        self.ip_model = None
        self.ip_scaler = None
        self.cic_binary_model = None
        self.cic_multi_model = None
        self.cic_binary_encoder = None
        self.cic_multi_encoder = None
        self.cic_features = None

        if not SKLEARN_AVAILABLE:
            logger.info("Usando classificação baseada em regras (sem scikit-learn)")
            return

        binary_path = os.path.join(models_dir, "ddos_binary_classifier.joblib")
        binary_enc_path = os.path.join(models_dir, "binary_label_encoder.joblib")
        if os.path.exists(binary_path):
            try:
                self.cic_binary_model = joblib.load(binary_path)
                if os.path.exists(binary_enc_path):
                    self.cic_binary_encoder = joblib.load(binary_enc_path)
                logger.info(f"CIC Binary model carregado (99.65%): {binary_path}")
            except Exception as e:
                logger.error(f"Erro ao carregar CIC Binary: {e}")

        multi_path = os.path.join(models_dir, "ddos_classifier_cic.joblib")
        multi_enc_path = os.path.join(models_dir, "cic_label_encoder.joblib")
        features_path = os.path.join(models_dir, "cic_features.joblib")
        if os.path.exists(multi_path):
            try:
                self.cic_multi_model = joblib.load(multi_path)
                if os.path.exists(multi_enc_path):
                    self.cic_multi_encoder = joblib.load(multi_enc_path)
                if os.path.exists(features_path):
                    self.cic_features = joblib.load(features_path)
                logger.info(f"CIC Multi-class model carregado (94.03%): {multi_path}")
            except Exception as e:
                logger.error(f"Erro ao carregar CIC Multi-class: {e}")

        ip_path = os.path.join(models_dir, "ip_classifier.joblib")
        scaler_path = os.path.join(models_dir, "ip_scaler.joblib")
        if os.path.exists(ip_path):
            try:
                self.ip_model = joblib.load(ip_path)
                if os.path.exists(scaler_path):
                    self.ip_scaler = joblib.load(scaler_path)
                    logger.info(f"IP classifier + scaler carregados: {ip_path}")
                else:
                    logger.info(f"IP classifier carregado (sem scaler): {ip_path}")
            except Exception as e:
                logger.error(f"Erro ao carregar IP classifier: {e}")

        if not any([self.cic_binary_model, self.cic_multi_model, self.ip_model]):
            logger.info("Nenhum modelo ML encontrado. Usando regras heurísticas.")


    def predict(self, features: dict) -> dict:
        """
        Classifica ameaça usando dados de API (AbuseIPDB, Cloudflare).

        Args:
            features: {abuse_score, total_reports, country_code, port}

        Returns:
            {severity, confidence, is_ddos, attack_type, risk_factors, model_used}
        """
        if self.ip_model and SKLEARN_AVAILABLE:
            result = self._predict_ip_model(features)
        else:
            result = self._predict_rules(features)

        if self.cic_binary_model and SKLEARN_AVAILABLE:
            result["cic_available"] = True
        else:
            result["cic_available"] = False

        return result


    def predict_flow(self, flow_features: dict) -> dict:
        """
        Classifica tráfego de rede usando os modelos CIC-DDoS2019.
        Aceita as 77 features do CICFlowMeter.

        Args:
            flow_features: dict com features de rede (Flow Duration,
                          Total Fwd Packets, Fwd Packet Length Mean, etc)

        Returns:
            {is_ddos, confidence_binary, attack_type, confidence_type,
             severity, model_used}

        Exemplo:
            >>> classifier.predict_flow({
            ...     "Flow Duration": 120000,
            ...     "Total Fwd Packets": 1500,
            ...     "Fwd Packet Length Mean": 64.0,
            ...     "SYN Flag Count": 1450,
            ...     ...
            ... })
            {
                "is_ddos": True,
                "confidence_binary": 99.8,
                "attack_type": "SYN Flood",
                "confidence_type": 96.2,
                "severity": "critical"
            }
        """
        if not SKLEARN_AVAILABLE:
            return {"is_ddos": False, "attack_type": "Unknown",
                    "severity": "low", "model_used": "none"}

        result = {
            "is_ddos": False,
            "confidence_binary": 0.0,
            "attack_type": "BENIGN",
            "confidence_type": 0.0,
            "severity": "low",
            "model_used": [],
        }

        try:
            if self.cic_features:
                feature_names = self.cic_features
            else:
                feature_names = list(flow_features.keys())

            X = np.array([[flow_features.get(f, 0.0) for f in feature_names]],
                         dtype=np.float32)
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

            if self.cic_binary_model:
                pred = self.cic_binary_model.predict(X)[0]
                if hasattr(self.cic_binary_model, "predict_proba"):
                    proba = self.cic_binary_model.predict_proba(X)[0]
                    confidence = max(proba) * 100
                else:
                    confidence = 95.0

                if self.cic_binary_encoder:
                    label = self.cic_binary_encoder.inverse_transform([pred])[0]
                else:
                    label = "DDoS" if pred == 1 else "BENIGN"

                result["is_ddos"] = (label != "BENIGN")
                result["confidence_binary"] = round(confidence, 1)
                result["model_used"].append("CIC-Binary-99.65%")

            if self.cic_multi_model and result["is_ddos"]:
                pred = self.cic_multi_model.predict(X)[0]
                if hasattr(self.cic_multi_model, "predict_proba"):
                    proba = self.cic_multi_model.predict_proba(X)[0]
                    confidence = max(proba) * 100
                else:
                    confidence = 85.0

                if self.cic_multi_encoder:
                    attack_type = self.cic_multi_encoder.inverse_transform([pred])[0]
                else:
                    attack_type = "DDoS"

                result["attack_type"] = attack_type
                result["confidence_type"] = round(confidence, 1)
                result["model_used"].append("CIC-Multi-94.03%")

            if result["is_ddos"]:
                conf = result["confidence_type"] or result["confidence_binary"]
                if conf >= 95:
                    result["severity"] = "critical"
                elif conf >= 80:
                    result["severity"] = "high"
                elif conf >= 60:
                    result["severity"] = "medium"
                else:
                    result["severity"] = "low"

        except Exception as e:
            logger.error(f"Erro na predição CIC: {e}")
            result["model_used"].append("error")

        return result


    def _predict_ip_model(self, features: dict) -> dict:
        """Predição usando IP classifier (AbuseIPDB features) com feature scaling."""
        try:
            abuse_score = features.get("abuse_score", 0)
            total_reports = features.get("total_reports", 0)
            country_code = features.get("country_code", "")
            port = features.get("port", 80)

            country_encoded = COUNTRY_RISK_SCORES.get(country_code, 30)
            X = np.array([[abuse_score, total_reports, country_encoded, port]])

            if self.ip_scaler is not None:
                X = self.ip_scaler.transform(X)

            prediction = self.ip_model.predict(X)[0]
            if hasattr(self.ip_model, "predict_proba"):
                proba = self.ip_model.predict_proba(X)[0]
                confidence = max(proba) * 100
            else:
                confidence = 75.0

            severity = self._score_to_severity(
                confidence if prediction else 100 - confidence
            )

            return {
                "severity": severity,
                "confidence": round(confidence, 1),
                "is_ddos": bool(prediction),
                "attack_type": "DDoS" if prediction else "BENIGN",
                "risk_factors": self._get_risk_factors(features),
                "model_used": "IP-Classifier",
            }
        except Exception as e:
            logger.error(f"Erro na predição IP model: {e}")
            return self._predict_rules(features)

    def _predict_rules(self, features: dict) -> dict:
        """Classificação baseada em regras (fallback sem ML)."""
        abuse_score = features.get("abuse_score", 0)
        total_reports = features.get("total_reports", 0)
        country_code = features.get("country_code", "")
        port = features.get("port", 80)

        score = 0
        score += abuse_score * 0.4
        score += min(total_reports * 0.5, 30)
        score += COUNTRY_RISK_SCORES.get(country_code, 30) * 0.2

        high_risk_ports = {53, 123, 161, 389, 1900, 11211}
        if port in high_risk_ports:
            score += 15

        severity = self._score_to_severity(score)
        is_ddos = score >= 50

        return {
            "severity": severity,
            "confidence": round(min(score, 100), 1),
            "is_ddos": is_ddos,
            "attack_type": "Suspicious" if is_ddos else "BENIGN",
            "risk_factors": self._get_risk_factors(features),
            "model_used": "Rules",
        }

    def _score_to_severity(self, score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 30:
            return "medium"
        return "low"

    def _get_risk_factors(self, features: dict) -> list:
        factors = []
        abuse = features.get("abuse_score", 0)
        reports = features.get("total_reports", 0)
        country = features.get("country_code", "")
        port = features.get("port", 0)

        if abuse >= 80:
            factors.append(f"Abuse score crítico ({abuse})")
        elif abuse >= 50:
            factors.append(f"Abuse score alto ({abuse})")

        if reports >= 100:
            factors.append(f"Muitos reports ({reports})")
        elif reports >= 10:
            factors.append(f"Reports moderados ({reports})")

        if country in ("CN", "RU", "IR", "UA", "VN"):
            factors.append(f"País de alto risco ({country})")

        if port in (53, 123, 161, 389, 1900, 11211):
            factors.append(f"Porta DDoS comum ({port})")

        return factors


    def get_model_info(self) -> dict:
        """Retorna informações sobre os modelos carregados."""
        info = {
            "cic_binary": {
                "loaded": self.cic_binary_model is not None,
                "accuracy": "99.65%",
                "classes": ["BENIGN", "DDoS"],
                "dataset": "CIC-DDoS2019 (UNB)",
            },
            "cic_multiclass": {
                "loaded": self.cic_multi_model is not None,
                "accuracy": "94.03%",
                "classes": list(self.cic_multi_encoder.classes_) if self.cic_multi_encoder else [],
                "dataset": "CIC-DDoS2019 (UNB)",
            },
            "ip_classifier": {
                "loaded": self.ip_model is not None,
                "features": ["abuse_score", "total_reports", "country_risk", "port"],
            },
            "fallback": "Rules-based (always available)",
        }
        return info


def train_model():
    """Treina o modelo IP classifier com dados sintéticos (fallback)."""
    if not SKLEARN_AVAILABLE:
        print("scikit-learn não instalado!")
        return

    import random
    random.seed(42)
    np.random.seed(42)

    print("=" * 60)
    print("  TREINAMENTO DO MODELO IP CLASSIFIER (Fallback)")
    print("=" * 60)

    n = 5000
    data = []
    labels = []
    for _ in range(n):
        is_attack = random.random() < 0.4
        if is_attack:
            abuse = random.gauss(75, 15)
            reports = random.randint(10, 500)
            country = random.choice([70, 65, 60, 55, 50])
            port = random.choice([53, 123, 80, 443, 161, 389, 1900, 22])
        else:
            abuse = random.gauss(15, 10)
            reports = random.randint(0, 10)
            country = random.choice([15, 20, 25, 30, 35])
            port = random.choice([80, 443, 8080, 3000, 5000, 22, 25])

        abuse = max(0, min(100, abuse))
        data.append([abuse, reports, country, port])
        labels.append(1 if is_attack else 0)

    X = np.array(data)
    y = np.array(labels)

    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.preprocessing import StandardScaler
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    print(f"Dataset carregado: {n} amostras")
    print(f"Treinamento: {len(X_train)} amostras")
    print(f"Teste:       {len(X_test)} amostras")

    model = GradientBoostingClassifier(
        n_estimators=100, max_depth=4, learning_rate=0.1, random_state=42
    )

    print("\nTreinando modelo GradientBoosting...")
    model.fit(X_train, y_train)

    cv_scores = cross_val_score(model, X_train, y_train, cv=5, scoring="f1_weighted", n_jobs=-1)
    print(f"  CV F1-Score (5-fold): {cv_scores.mean()*100:.2f}% (±{cv_scores.std()*100:.2f}%)")

    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)

    print("─" * 40)
    print(f"  Acurácia: {accuracy * 100:.2f}%")
    print("─" * 40)

    print("Relatório de Classificação:")
    print(classification_report(y_test, y_pred,
          target_names=["Benigno", "DDoS"], digits=2))

    cm = confusion_matrix(y_test, y_pred)
    print(f"Matriz de Confusão:")
    print(f"  TN={cm[0][0]:4d}  FP={cm[0][1]:4d}")
    print(f"  FN={cm[1][0]:4d}  TP={cm[1][1]:4d}")

    features = ["abuse_score", "total_reports", "country_risk", "port"]
    importances = model.feature_importances_
    print("\nImportância das Features:")
    for feat, imp in sorted(zip(features, importances), key=lambda x: -x[1]):
        bar = "█" * int(imp * 40)
        print(f"  {feat:20s} {imp:.3f} {bar}")

    os.makedirs("models", exist_ok=True)
    model_path = "models/ip_classifier.joblib"
    scaler_path = "models/ip_scaler.joblib"
    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)
    print(f"\nModelo salvo em: {model_path}")
    print(f"Scaler salvo em: {scaler_path}")
