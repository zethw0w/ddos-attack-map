# REFERÊNCIAS: [REF 14] @sagar9225 - Threat Intel Aggregator (persistência de dados correlacionados)
"""
=============================================================================
  DATABASE - Persistência de Ataques com SQLite
=============================================================================
  Armazena todos os ataques detectados para consulta histórica,
  análise de tendências e geração de relatórios.

  Tabelas:
    - attacks: registro de cada ataque individual
    - attack_stats: estatísticas agregadas por hora

  Funcionalidades:
    - Inserção assíncrona (não bloqueia o pipeline)
    - Consulta por período, IP, país, tipo de ataque
    - Estatísticas agregadas (top IPs, países, tipos)
    - Limpeza automática de registros antigos
    - Export para CSV
=============================================================================
"""

import sqlite3
import os
import json
import csv
import logging
import threading
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from contextlib import contextmanager

logger = logging.getLogger("database")


class AttackDatabase:
    """
    Banco de dados SQLite para persistência de ataques.
    Thread-safe com connection pooling simples.
    """

    def __init__(self, db_path: str = None):
        if db_path is None:
            # Procura a pasta data/ relativa ao backend
            base_dir = os.path.dirname(os.path.abspath(__file__))
            data_dir = os.path.join(base_dir, "..", "data")
            os.makedirs(data_dir, exist_ok=True)
            db_path = os.path.join(data_dir, "attacks.db")

        self.db_path = db_path
        self._local = threading.local()
        self._init_db()
        logger.info(f"Banco de dados inicializado: {db_path}")

    @contextmanager
    def _get_conn(self):
        """Conexão thread-safe com o SQLite."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path)
            self._local.conn.row_factory = sqlite3.Row
            self._local.conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn.execute("PRAGMA synchronous=NORMAL")
        try:
            yield self._local.conn
        except Exception as e:
            self._local.conn.rollback()
            logger.error(f"Erro no banco: {e}")
            raise

    def _init_db(self):
        """Cria as tabelas se não existirem."""
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS attacks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    target_ip TEXT,
                    source_lat REAL,
                    source_lng REAL,
                    source_country TEXT,
                    source_city TEXT,
                    target_lat REAL,
                    target_lng REAL,
                    target_country TEXT,
                    target_city TEXT,
                    attack_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'medium',
                    abuse_score INTEGER DEFAULT 0,
                    port INTEGER,
                    bandwidth_mbps REAL DEFAULT 0,
                    protocol TEXT,
                    source TEXT DEFAULT 'unknown',
                    raw_data TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_attacks_timestamp
                    ON attacks(timestamp);
                CREATE INDEX IF NOT EXISTS idx_attacks_source_ip
                    ON attacks(source_ip);
                CREATE INDEX IF NOT EXISTS idx_attacks_type
                    ON attacks(attack_type);
                CREATE INDEX IF NOT EXISTS idx_attacks_severity
                    ON attacks(severity);
                CREATE INDEX IF NOT EXISTS idx_attacks_country
                    ON attacks(source_country);

                CREATE TABLE IF NOT EXISTS attack_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hour TEXT NOT NULL UNIQUE,
                    total_attacks INTEGER DEFAULT 0,
                    unique_ips INTEGER DEFAULT 0,
                    top_type TEXT,
                    top_country TEXT,
                    avg_abuse_score REAL DEFAULT 0,
                    total_bandwidth_mbps REAL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_stats_hour
                    ON attack_stats(hour);
            """)
            conn.commit()

    # ─── Inserção ──────────────────────────────────────────────────

    def save_attack(self, attack: dict) -> int:
        """
        Salva um ataque no banco.
        Retorna o ID do registro inserido.
        """
        with self._get_conn() as conn:
            cursor = conn.execute("""
                INSERT INTO attacks (
                    timestamp, source_ip, target_ip,
                    source_lat, source_lng, source_country, source_city,
                    target_lat, target_lng, target_country, target_city,
                    attack_type, severity, abuse_score,
                    port, bandwidth_mbps, protocol, source, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                attack.get("timestamp", datetime.utcnow().isoformat()),
                attack.get("source_ip", "unknown"),
                attack.get("target_ip"),
                attack.get("source_lat") or attack.get("src_lat"),
                attack.get("source_lng") or attack.get("src_lng"),
                attack.get("source_country") or attack.get("src_country"),
                attack.get("source_city") or attack.get("src_city"),
                attack.get("target_lat") or attack.get("tgt_lat"),
                attack.get("target_lng") or attack.get("tgt_lng"),
                attack.get("target_country") or attack.get("tgt_country"),
                attack.get("target_city") or attack.get("tgt_city"),
                attack.get("attack_type", "Unknown"),
                attack.get("severity", "medium"),
                attack.get("abuse_score", 0),
                attack.get("port"),
                attack.get("bandwidth_mbps", 0),
                attack.get("protocol"),
                attack.get("source", "unknown"),
                json.dumps(attack) if attack else None,
            ))
            conn.commit()
            return cursor.lastrowid

    def save_attacks_batch(self, attacks: List[dict]) -> int:
        """Salva múltiplos ataques de uma vez (mais eficiente)."""
        count = 0
        with self._get_conn() as conn:
            for attack in attacks:
                try:
                    conn.execute("""
                        INSERT INTO attacks (
                            timestamp, source_ip, target_ip,
                            source_lat, source_lng, source_country, source_city,
                            target_lat, target_lng, target_country, target_city,
                            attack_type, severity, abuse_score,
                            port, bandwidth_mbps, protocol, source, raw_data
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        attack.get("timestamp", datetime.utcnow().isoformat()),
                        attack.get("source_ip", "unknown"),
                        attack.get("target_ip"),
                        attack.get("source_lat") or attack.get("src_lat"),
                        attack.get("source_lng") or attack.get("src_lng"),
                        attack.get("source_country") or attack.get("src_country"),
                        attack.get("source_city") or attack.get("src_city"),
                        attack.get("target_lat") or attack.get("tgt_lat"),
                        attack.get("target_lng") or attack.get("tgt_lng"),
                        attack.get("target_country") or attack.get("tgt_country"),
                        attack.get("target_city") or attack.get("tgt_city"),
                        attack.get("attack_type", "Unknown"),
                        attack.get("severity", "medium"),
                        attack.get("abuse_score", 0),
                        attack.get("port"),
                        attack.get("bandwidth_mbps", 0),
                        attack.get("protocol"),
                        attack.get("source", "unknown"),
                        json.dumps(attack) if attack else None,
                    ))
                    count += 1
                except Exception as e:
                    logger.error(f"Erro ao salvar ataque: {e}")
            conn.commit()
        return count

    # ─── Consultas ─────────────────────────────────────────────────

    def get_recent(self, limit: int = 50) -> List[dict]:
        """Retorna os ataques mais recentes."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT * FROM attacks
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_by_period(self, start: str, end: str = None,
                      limit: int = 1000) -> List[dict]:
        """
        Retorna ataques num período.
        start/end no formato ISO: '2026-03-26T00:00:00'
        """
        if end is None:
            end = datetime.utcnow().isoformat()
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT * FROM attacks
                WHERE timestamp BETWEEN ? AND ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (start, end, limit)).fetchall()
            return [dict(r) for r in rows]

    def get_by_ip(self, ip: str, limit: int = 100) -> List[dict]:
        """Retorna todos os ataques de um IP específico."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT * FROM attacks
                WHERE source_ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (ip, limit)).fetchall()
            return [dict(r) for r in rows]

    def get_by_country(self, country: str, limit: int = 100) -> List[dict]:
        """Retorna ataques de um país específico."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT * FROM attacks
                WHERE source_country = ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (country,limit)).fetchall()
            return [dict(r) for r in rows]

    def get_by_type(self, attack_type: str, limit: int = 100) -> List[dict]:
        """Retorna ataques de um tipo específico."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT * FROM attacks
                WHERE attack_type LIKE ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (f"%{attack_type}%", limit)).fetchall()
            return [dict(r) for r in rows]

    def search(self, query: str = None, country: str = None,
               attack_type: str = None, severity: str = None,
               start: str = None, end: str = None,
               limit: int = 100) -> List[dict]:
        """Busca avançada com múltiplos filtros."""
        conditions = []
        params = []

        if query:
            conditions.append("(source_ip LIKE ? OR source_country LIKE ? OR attack_type LIKE ?)")
            params.extend([f"%{query}%"] * 3)
        if country:
            conditions.append("source_country = ?")
            params.append(country)
        if attack_type:
            conditions.append("attack_type LIKE ?")
            params.append(f"%{attack_type}%")
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if start:
            conditions.append("timestamp >= ?")
            params.append(start)
        if end:
            conditions.append("timestamp <= ?")
            params.append(end)

        where = " AND ".join(conditions) if conditions else "1=1"
        params.append(limit)

        with self._get_conn() as conn:
            rows = conn.execute(f"""
                SELECT * FROM attacks
                WHERE {where}
                ORDER BY timestamp DESC
                LIMIT ?
            """, params).fetchall()
            return [dict(r) for r in rows]

    # ─── Estatísticas ──────────────────────────────────────────────

    def get_stats(self) -> dict:
        """Estatísticas gerais do banco."""
        with self._get_conn() as conn:
            total = conn.execute(
                "SELECT COUNT(*) as c FROM attacks"
            ).fetchone()["c"]

            unique_ips = conn.execute(
                "SELECT COUNT(DISTINCT source_ip) as c FROM attacks"
            ).fetchone()["c"]

            today = datetime.utcnow().strftime("%Y-%m-%d")
            today_count = conn.execute(
                "SELECT COUNT(*) as c FROM attacks WHERE timestamp >= ?",
                (today,)
            ).fetchone()["c"]

            last_hour = (datetime.utcnow() - timedelta(hours=1)).isoformat()
            hour_count = conn.execute(
                "SELECT COUNT(*) as c FROM attacks WHERE timestamp >= ?",
                (last_hour,)
            ).fetchone()["c"]

            return {
                "total_attacks": total,
                "unique_ips": unique_ips,
                "attacks_today": today_count,
                "attacks_last_hour": hour_count,
            }

    def get_top_source_ips(self, limit: int = 10) -> List[dict]:
        """Top IPs atacantes."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT source_ip, source_country,
                       COUNT(*) as total,
                       MAX(abuse_score) as max_abuse,
                       MAX(timestamp) as last_seen
                FROM attacks
                GROUP BY source_ip
                ORDER BY total DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_top_countries(self, limit: int = 10) -> List[dict]:
        """Top países de origem."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT source_country,
                       COUNT(*) as total,
                       COUNT(DISTINCT source_ip) as unique_ips,
                       AVG(abuse_score) as avg_abuse
                FROM attacks
                WHERE source_country IS NOT NULL
                GROUP BY source_country
                ORDER BY total DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_top_attack_types(self, limit: int = 10) -> List[dict]:
        """Top tipos de ataque."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT attack_type,
                       COUNT(*) as total,
                       COUNT(DISTINCT source_ip) as unique_ips
                FROM attacks
                GROUP BY attack_type
                ORDER BY total DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_severity_distribution(self) -> List[dict]:
        """Distribuição por severidade."""
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT severity, COUNT(*) as total
                FROM attacks
                GROUP BY severity
                ORDER BY total DESC
            """).fetchall()
            return [dict(r) for r in rows]

    def get_timeline(self, hours: int = 24) -> List[dict]:
        """Ataques por hora nas últimas N horas."""
        since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
        with self._get_conn() as conn:
            rows = conn.execute("""
                SELECT
                    strftime('%Y-%m-%d %H:00', timestamp) as hour,
                    COUNT(*) as total,
                    COUNT(DISTINCT source_ip) as unique_ips
                FROM attacks
                WHERE timestamp >= ?
                GROUP BY hour
                ORDER BY hour ASC
            """, (since,)).fetchall()
            return [dict(r) for r in rows]

    # ─── Manutenção ────────────────────────────────────────────────

    def cleanup(self, days: int = 30):
        """Remove registros mais antigos que N dias."""
        cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
        with self._get_conn() as conn:
            result = conn.execute(
                "DELETE FROM attacks WHERE timestamp < ?", (cutoff,)
            )
            conn.commit()
            deleted = result.rowcount
            if deleted > 0:
                conn.execute("VACUUM")
                logger.info(f"Limpeza: {deleted} registros removidos (> {days} dias)")
            return deleted

    def export_csv(self, filepath: str, limit: int = 10000) -> str:
        """Exporta ataques para CSV."""
        attacks = self.get_recent(limit=limit)
        if not attacks:
            return None

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                k for k in attacks[0].keys() if k != "raw_data"
            ])
            writer.writeheader()
            for a in attacks:
                row = {k: v for k, v in a.items() if k != "raw_data"}
                writer.writerow(row)

        logger.info(f"Exportado {len(attacks)} ataques para {filepath}")
        return filepath

    def get_db_size(self) -> str:
        """Retorna o tamanho do banco em formato legível."""
        size = os.path.getsize(self.db_path)
        if size < 1024:
            return f"{size} B"
        elif size < 1024 * 1024:
            return f"{size / 1024:.1f} KB"
        else:
            return f"{size / (1024 * 1024):.1f} MB"
