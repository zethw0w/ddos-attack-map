# REFERÊNCIAS: [REF 8] @nayangoel - ML Híbrido em Cybersecurity (GradientBoosting + regras como fallback)
"""
=============================================================================
  MÓDULO: Classificador de Ameaças (Machine Learning)
  Descrição: Modelo ML que classifica IPs como ameaça DDoS baseado em
             features como abuse_score, total_reports e país de origem.
=============================================================================
  Dois modos de operação:
    1. Modelo treinado (scikit-learn) - quando disponível
    2. Heurísticas baseadas em regras - fallback sem ML
=============================================================================
"""

import os
import logging
import hashlib
from typing import Dict, Optional

logger = logging.getLogger("threat-classifier")

# Tenta importar sklearn
try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.preprocessing import LabelEncoder
    import joblib
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("scikit-learn não instalado. Usando classificação por regras.")


# ─── Encoder de países ────────────────────────────────────────────
# Países mais comuns em ataques DDoS (baseado em relatórios Cloudflare)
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
    Classificador de ameaças que combina ML e heurísticas.

    O modelo classifica ataques em 4 severidades:
    - critical: Score >= 80, alta confiança de DDoS
    - high: Score 60-79, provável ataque
    - medium: Score 30-59, atividade suspeita
    - low: Score < 30, provavelmente benigno
    """

    def __init__(self, model_path: str = "models/ip_classifier.joblib"):
        self.model = None
        self.label_encoder = None

        # Tenta carregar modelo treinado
        if SKLEARN_AVAILABLE and os.path.exists(model_path):
            try:
                self.model = joblib.load(model_path)
                encoder_path = model_path.replace("ip_classifier", "country_encoder")
                if os.path.exists(encoder_path):
                    self.label_encoder = joblib.load(encoder_path)
                logger.info(f"Modelo ML carregado de: {model_path}")
            except Exception as e:
                logger.error(f"Erro ao carregar modelo: {e}")

        if not self.model:
            logger.info("Usando classificação baseada em regras (sem modelo ML)")

    def predict(self, features: dict) -> dict:
        """
        Classifica uma ameaça baseado nas features fornecidas.

        Args:
            features: dict com:
                - abuse_score (int): Score do AbuseIPDB (0-100)
                - total_reports (int): Total de reports no AbuseIPDB
                - country_code (str): Código ISO do país de origem
                - port (int): Porta alvo do ataque

        Returns:
            dict com:
                - severity (str): critical/high/medium/low
                - confidence (float): 0-100
                - is_ddos (bool): predição binária
                - risk_factors (list): fatores que contribuíram

        Exemplo:
            >>> classifier.predict({
            ...     "abuse_score": 85,
            ...     "total_reports": 142,
            ...     "country_code": "CN",
            ...     "port": 53
            ... })
            {
                "severity": "critical",
                "confidence": 92.5,
                "is_ddos": True,
                "risk_factors": ["Alto abuse score (85)", "País de alto risco (CN)"]
            }
        """
        if self.model and SKLEARN_AVAILABLE:
            return self._predict_ml(features)
        else:
            return self._predict_rules(features)

    def _predict_ml(self, features: dict) -> dict:
        """Predição usando modelo ML treinado."""
        try:
            abuse_score = features.get("abuse_score", 0)
            total_reports = features.get("total_reports", 0)
            country_code = features.get("country_code", "")
            port = features.get("port", 80)

            # Encode country
            country_encoded = COUNTRY_RISK_SCORES.get(country_code, 30)

            # Montar feature vector
            X = np.array([[abuse_score, total_reports, country_encoded, port]])

            # Predição
            prediction = self.model.predict(X)[0]

            # Probabilidade (se o modelo suportar)
            if hasattr(self.model, "predict_proba"):
                proba = self.model.predict_proba(X)[0]
                confidence = max(proba) * 100
            else:
                confidence = 75.0

            # Mapear para severidade
            severity = self._score_to_severity(confidence if prediction else 100 - confidence)

            return {
                "severity": severity,
                "confidence": round(confidence, 1),
                "is_ddos": bool(prediction),
                "risk_factors": self._get_risk_factors(features),
            }

        except Exception as e:
            logger.error(f"Erro na predição ML: {e}")
            return self._predict_rules(features)

    def _predict_rules(self, features: dict) -> dict:
        """
        Classificação baseada em regras (fallback).
        Usa uma pontuação ponderada das features.
        """
        abuse_score = features.get("abuse_score", 0)
        total_reports = features.get("total_reports", 0)
        country_code = features.get("country_code", "")
        port = features.get("port", 80)

        # ─── Calcular pontuação composta ───────────────────────────
        score = 0
        risk_factors = []

        # 1. Abuse score (peso: 40%)
        score += abuse_score * 0.4
        if abuse_score >= 80:
            risk_factors.append(f"Alto abuse score ({abuse_score})")
        elif abuse_score >= 50:
            risk_factors.append(f"Abuse score moderado ({abuse_score})")

        # 2. Total de reports (peso: 25%)
        report_score = min(total_reports / 10, 100)  # Normaliza para 0-100
        score += report_score * 0.25
        if total_reports >= 100:
            risk_factors.append(f"Muitos reports ({total_reports})")
        elif total_reports >= 20:
            risk_factors.append(f"Reports moderados ({total_reports})")

        # 3. País de origem (peso: 20%)
        country_risk = COUNTRY_RISK_SCORES.get(country_code, 30)
        score += country_risk * 0.2
        if country_risk >= 50:
            risk_factors.append(f"País de alto risco ({country_code})")

        # 4. Porta alvo (peso: 15%)
        high_risk_ports = {53, 123, 161, 1900, 11211}  # Portas de amplificação
        medium_risk_ports = {80, 443, 22, 3389}
        if port in high_risk_ports:
            score += 15
            risk_factors.append(f"Porta de amplificação ({port})")
        elif port in medium_risk_ports:
            score += 8
        else:
            score += 5

        # ─── Determinar resultado ──────────────────────────────────
        score = min(score, 100)
        severity = self._score_to_severity(score)

        return {
            "severity": severity,
            "confidence": round(score, 1),
            "is_ddos": score >= 50,
            "risk_factors": risk_factors,
        }

    def _score_to_severity(self, score: float) -> str:
        """Converte pontuação numérica em nível de severidade."""
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 30:
            return "medium"
        else:
            return "low"

    def _get_risk_factors(self, features: dict) -> list:
        """Lista os fatores de risco para explicabilidade."""
        factors = []
        abuse_score = features.get("abuse_score", 0)
        total_reports = features.get("total_reports", 0)
        country_code = features.get("country_code", "")
        port = features.get("port", 80)

        if abuse_score >= 80:
            factors.append(f"Alto abuse score ({abuse_score})")
        if total_reports >= 50:
            factors.append(f"Muitos reports ({total_reports})")
        if COUNTRY_RISK_SCORES.get(country_code, 30) >= 50:
            factors.append(f"País de alto risco ({country_code})")
        if port in {53, 123, 161, 1900, 11211}:
            factors.append(f"Porta de amplificação ({port})")

        return factors


# ─── Script de Treinamento ─────────────────────────────────────────

def train_model(data_path: str = "data/training_ips.csv", output_dir: str = "models/"):
    """
    Treina o modelo de classificação a partir de um CSV com IPs rotulados.

    O CSV deve ter as colunas:
        abuse_score, total_reports, country_code, port, is_ddos

    Exemplo de uso:
        python -c "from threat_classifier import train_model; train_model()"

    Ou gere dados de treinamento primeiro:
        python -c "from threat_classifier import generate_training_data; generate_training_data()"
    """
    if not SKLEARN_AVAILABLE:
        print("ERRO: scikit-learn não instalado. Execute: pip install scikit-learn")
        return

    import pandas as pd
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, confusion_matrix

    print("=" * 60)
    print("  TREINAMENTO DO MODELO DE CLASSIFICAÇÃO DE AMEAÇAS")
    print("=" * 60)

    # Carregar dados
    if os.path.exists(data_path):
        df = pd.read_csv(data_path)
        print(f"\nDataset carregado: {len(df)} amostras")
    else:
        print(f"\nDataset não encontrado em {data_path}")
        print("Gerando dados de treinamento sintéticos...")
        df = _generate_synthetic_data()
        os.makedirs(os.path.dirname(data_path) or "data", exist_ok=True)
        df.to_csv(data_path, index=False)
        print(f"Dataset salvo em: {data_path}")

    # Preparar features
    df["country_risk"] = df["country_code"].map(
        lambda x: COUNTRY_RISK_SCORES.get(x, 30)
    )

    X = df[["abuse_score", "total_reports", "country_risk", "port"]].values
    y = df["is_ddos"].values

    # Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"\nTreinamento: {len(X_train)} amostras")
    print(f"Teste:       {len(X_test)} amostras")

    # Treinar modelo
    model = GradientBoostingClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.1,
        random_state=42
    )

    print("\nTreinando modelo GradientBoosting...")
    model.fit(X_train, y_train)

    # Avaliar
    y_pred = model.predict(X_test)
    accuracy = model.score(X_test, y_test)

    print(f"\n{'─' * 40}")
    print(f"  Acurácia: {accuracy:.2%}")
    print(f"{'─' * 40}")
    print("\nRelatório de Classificação:")
    print(classification_report(y_test, y_pred, target_names=["Benigno", "DDoS"]))

    print("\nMatriz de Confusão:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  TN={cm[0][0]:4d}  FP={cm[0][1]:4d}")
    print(f"  FN={cm[1][0]:4d}  TP={cm[1][1]:4d}")

    # Feature importance
    feature_names = ["abuse_score", "total_reports", "country_risk", "port"]
    importances = model.feature_importances_
    print("\nImportância das Features:")
    for name, imp in sorted(zip(feature_names, importances), key=lambda x: -x[1]):
        bar = "█" * int(imp * 40)
        print(f"  {name:20s} {imp:.3f} {bar}")

    # Salvar modelo
    os.makedirs(output_dir, exist_ok=True)
    model_path = os.path.join(output_dir, "ip_classifier.joblib")
    joblib.dump(model, model_path)
    print(f"\nModelo salvo em: {model_path}")
    print("=" * 60)


def _generate_synthetic_data(n_samples: int = 5000):
    """Gera dados sintéticos para treinamento quando não há dataset real."""
    import pandas as pd
    import random

    data = []
    countries = list(COUNTRY_RISK_SCORES.keys())

    for _ in range(n_samples):
        is_ddos = random.random() < 0.4  # 40% são DDoS

        if is_ddos:
            abuse_score = random.gauss(75, 15)
            total_reports = int(random.gauss(100, 50))
            country = random.choices(
                countries,
                weights=[COUNTRY_RISK_SCORES[c] for c in countries],
                k=1
            )[0]
            port = random.choice([53, 80, 123, 443, 1900, 11211])
        else:
            abuse_score = random.gauss(15, 10)
            total_reports = int(random.gauss(5, 5))
            country = random.choice(countries)
            port = random.choice([80, 443, 22, 8080, 3000, 5000])

        data.append({
            "abuse_score": max(0, min(100, int(abuse_score))),
            "total_reports": max(0, total_reports),
            "country_code": country,
            "port": port,
            "is_ddos": int(is_ddos),
        })

    return pd.DataFrame(data)


def generate_training_data(output_path: str = "data/training_ips.csv", n_samples: int = 5000):
    """Gera e salva dados de treinamento sintéticos."""
    df = _generate_synthetic_data(n_samples)
    os.makedirs(os.path.dirname(output_path) or "data", exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"Dados de treinamento gerados: {output_path} ({n_samples} amostras)")


if __name__ == "__main__":
    train_model()
