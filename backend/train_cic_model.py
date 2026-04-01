"""
=============================================================================
  TREINAMENTO ML COM DATASET REAL — CIC-DDoS2019
=============================================================================
  Dataset: kaggle.com/datasets/dhoogla/cicddos2019
  Origem:  Canadian Institute for Cybersecurity (UNB)
  Paper:   Sharafaldin et al., 2019 (IEEE)

  Features: 87 features de tráfego extraídas com CICFlowMeter-V3
  Classes:  BENIGN + 12 tipos de DDoS (SYN, UDP, DNS, LDAP, NTP, etc)

  Este script:
    1. Carrega o CSV do dataset (baixado do Kaggle)
    2. Limpa dados (NaN, infinitos, duplicatas)
    3. Seleciona as 20 features mais importantes
    4. Treina Random Forest (melhor accuracy nos papers: 99%+)
    5. Gera relatório completo (accuracy, F1, confusion matrix)
    6. Salva modelo em models/ddos_classifier_cic.joblib

  Uso:
    python train_cic_model.py --data "caminho/para/csv"

  Kaggle download:
    1. Acesse: kaggle.com/datasets/dhoogla/cicddos2019
    2. Baixe o arquivo CSV (ex: Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv)
    3. Coloque em: backend/data/
    4. Rode: python train_cic_model.py --data data/CIC-DDoS2019.csv
=============================================================================
"""

import os
import sys
import argparse
import warnings
import numpy as np
import pandas as pd
import joblib
import logging
from datetime import datetime

from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    f1_score,
)

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("cic-trainer")


TOP_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Max",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Fwd PSH Flags",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Destination Port",
]


def find_label_column(df):
    """Encontra a coluna de label (varia entre versões do dataset)."""
    candidates = [" Label", "Label", "label", " label"]
    for c in candidates:
        if c in df.columns:
            return c
    for c in df.columns:
        if "label" in c.lower():
            return c
    raise ValueError(
        f"Coluna de label não encontrada. Colunas disponíveis: {list(df.columns[-5:])}"
    )


def find_available_features(df, desired_features):
    """Encontra quais features do dataset batem com as desejadas."""
    available = []
    col_map = {}

    df.columns = df.columns.str.strip()

    for feat in desired_features:
        feat_clean = feat.strip()
        if feat_clean in df.columns:
            available.append(feat_clean)
        else:
            for col in df.columns:
                if col.strip().lower() == feat_clean.lower():
                    available.append(col.strip())
                    break

    return available


def clean_dataset(df, label_col):
    """Limpa o dataset: remove NaN, infinitos, duplicatas."""
    initial_size = len(df)
    logger.info(f"Dataset bruto: {initial_size:,} linhas, {len(df.columns)} colunas")

    df.columns = df.columns.str.strip()
    label_col = label_col.strip()

    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    keep_cols = numeric_cols + [label_col]
    df = df[[c for c in keep_cols if c in df.columns]]

    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    df.dropna(inplace=True)

    df.drop_duplicates(inplace=True)

    final_size = len(df)
    removed = initial_size - final_size
    logger.info(f"Após limpeza: {final_size:,} linhas ({removed:,} removidas)")

    return df


def balance_dataset(df, label_col, max_per_class=50000):
    """Balanceia o dataset (amostra igual por classe)."""
    classes = df[label_col].value_counts()
    logger.info(f"\nDistribuição original:")
    for cls, count in classes.items():
        logger.info(f"  {cls:25s} {count:>10,}")

    balanced = df.groupby(label_col).apply(
        lambda x: x.sample(n=min(len(x), max_per_class), random_state=42)
    ).reset_index(drop=True)

    classes_bal = balanced[label_col].value_counts()
    logger.info(f"\nDistribuição balanceada:")
    for cls, count in classes_bal.items():
        logger.info(f"  {cls:25s} {count:>10,}")

    logger.info(f"Total após balanceamento: {len(balanced):,}")
    return balanced


def train_model(data_path, output_dir="models", max_samples=50000, binary=False):
    """
    Treina o classificador Random Forest com o dataset CIC-DDoS2019.

    Args:
        data_path: Caminho para o CSV do dataset
        output_dir: Pasta para salvar o modelo
        max_samples: Máximo de amostras por classe
        binary: Se True, classifica apenas BENIGN vs DDoS (mais simples)
    """

    print("=" * 70)
    print("  TREINAMENTO ML — CIC-DDoS2019 (Dataset Real)")
    print("=" * 70)
    print(f"  Dataset:  {data_path}")
    print(f"  Modo:     {'Binário (BENIGN vs DDoS)' if binary else 'Multi-classe (tipo de ataque)'}")
    print(f"  Max/classe: {max_samples:,}")
    print("=" * 70)

    logger.info("\n1. Carregando dataset...")

    if not os.path.exists(data_path):
        print(f"\n  ERRO: Arquivo não encontrado: {data_path}")
        print(f"\n  Para baixar o dataset:")
        print(f"  1. Acesse: https://www.kaggle.com/datasets/dhoogla/cicddos2019")
        print(f"  2. Baixe o CSV e coloque em: backend/data/")
        print(f"  3. Rode: python train_cic_model.py --data data/NOME_DO_ARQUIVO.csv")
        return

    try:
        df = pd.read_csv(data_path, low_memory=False, encoding="utf-8")
    except UnicodeDecodeError:
        df = pd.read_csv(data_path, low_memory=False, encoding="latin-1")

    label_col = find_label_column(df)
    logger.info(f"Coluna de label encontrada: '{label_col}'")
    label_col_clean = label_col.strip()

    df = clean_dataset(df, label_col)

    if binary:
        df[label_col_clean] = df[label_col_clean].apply(
            lambda x: "BENIGN" if x.strip().upper() == "BENIGN" else "DDoS"
        )
        logger.info("Modo binário: BENIGN vs DDoS")

    logger.info("\n2. Balanceando dataset...")
    df = balance_dataset(df, label_col_clean, max_per_class=max_samples)

    logger.info("\n3. Selecionando features...")
    available = find_available_features(df, TOP_FEATURES)
    logger.info(f"Features disponíveis: {len(available)} de {len(TOP_FEATURES)}")

    if len(available) < 5:
        logger.error("Poucas features encontradas. Usando todas as numéricas.")
        available = df.select_dtypes(include=[np.number]).columns.tolist()
        available = [c for c in available if c != label_col_clean]

    logger.info(f"Features selecionadas ({len(available)}):")
    for f in available[:10]:
        logger.info(f"  • {f}")
    if len(available) > 10:
        logger.info(f"  ... e mais {len(available) - 10}")

    X = df[available].values
    y = df[label_col_clean].values

    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    n_classes = len(label_encoder.classes_)
    logger.info(f"\nClasses ({n_classes}): {list(label_encoder.classes_)}")

    logger.info("\n4. Dividindo train/test (80/20)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
    )
    logger.info(f"Treinamento: {len(X_train):,} amostras")
    logger.info(f"Teste:       {len(X_test):,} amostras")

    logger.info("\n5. Treinando Random Forest...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        max_features="sqrt",
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )

    start = datetime.now()
    model.fit(X_train, y_train)
    train_time = (datetime.now() - start).total_seconds()
    logger.info(f"Tempo de treinamento: {train_time:.1f}s")

    logger.info("\n6. Validação cruzada (5-fold estratificado)...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(
        model, X_train, y_train, cv=cv, scoring="f1_weighted", n_jobs=-1
    )
    print(f"\n  CV F1-Score (5-fold): {cv_scores.mean()*100:.2f}% (±{cv_scores.std()*100:.2f}%)")
    logger.info(f"CV scores por fold: {[f'{s*100:.2f}%' for s in cv_scores]}")

    logger.info("\n7. Avaliando modelo no test set...")
    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred, average="weighted")

    print("\n" + "─" * 50)
    print(f"  Acurácia:  {accuracy * 100:.2f}%")
    print(f"  F1-Score:  {f1 * 100:.2f}%")
    print("─" * 50)

    print("\nRelatório de Classificação:")
    print(classification_report(
        y_test, y_pred,
        target_names=label_encoder.classes_,
        digits=4,
        zero_division=0,
    ))

    cm = confusion_matrix(y_test, y_pred)
    if n_classes <= 6:
        print("Matriz de Confusão:")
        print(cm)

    importances = model.feature_importances_
    feat_imp = sorted(
        zip(available, importances), key=lambda x: x[1], reverse=True
    )

    print("\nTop 15 Features Mais Importantes:")
    for feat, imp in feat_imp[:15]:
        bar = "█" * int(imp * 100)
        print(f"  {feat:35s} {imp:.4f} {bar}")

    os.makedirs(output_dir, exist_ok=True)

    model_path = os.path.join(output_dir, "ddos_classifier_cic.joblib")
    encoder_path = os.path.join(output_dir, "cic_label_encoder.joblib")
    features_path = os.path.join(output_dir, "cic_features.joblib")

    joblib.dump(model, model_path)
    joblib.dump(label_encoder, encoder_path)
    joblib.dump(available, features_path)

    model_size = os.path.getsize(model_path) / (1024 * 1024)

    print(f"\nModelo salvo:")
    print(f"  Classificador:  {model_path} ({model_size:.1f} MB)")
    print(f"  Label Encoder:  {encoder_path}")
    print(f"  Features:       {features_path}")

    print("\n" + "=" * 70)
    print("  RESUMO DO TREINAMENTO")
    print("=" * 70)
    print(f"  Dataset:        CIC-DDoS2019 (Kaggle/dhoogla)")
    print(f"  Amostras:       {len(X_train) + len(X_test):,}")
    print(f"  Features:       {len(available)}")
    print(f"  Classes:        {n_classes} ({', '.join(label_encoder.classes_[:5])}{'...' if n_classes > 5 else ''})")
    print(f"  Algoritmo:      Random Forest (100 trees, max_depth=20)")
    print(f"  Acurácia:       {accuracy * 100:.2f}%")
    print(f"  F1-Score:       {f1 * 100:.2f}%")
    print(f"  Tempo:          {train_time:.1f}s")
    print(f"  Modelo:         {model_path}")
    print("=" * 70)
    print(f"\n  Referência: Sharafaldin, Lashkari, Hakak & Ghorbani (2019)")
    print(f"  'Developing Realistic Distributed Denial of Service Attack Dataset'")
    print(f"  IEEE International Conference on Big Data")
    print("=" * 70)

    return model, label_encoder, available


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Treinar classificador DDoS com CIC-DDoS2019"
    )
    parser.add_argument(
        "--data", "-d",
        required=True,
        help="Caminho para o CSV do dataset CIC-DDoS2019"
    )
    parser.add_argument(
        "--max-samples", "-m",
        type=int,
        default=50000,
        help="Máximo de amostras por classe (default: 50000)"
    )
    parser.add_argument(
        "--binary", "-b",
        action="store_true",
        help="Modo binário: BENIGN vs DDoS (em vez de multi-classe)"
    )
    parser.add_argument(
        "--output", "-o",
        default="models",
        help="Pasta para salvar o modelo (default: models/)"
    )

    args = parser.parse_args()
    train_model(
        data_path=args.data,
        output_dir=args.output,
        max_samples=args.max_samples,
        binary=args.binary,
    )
