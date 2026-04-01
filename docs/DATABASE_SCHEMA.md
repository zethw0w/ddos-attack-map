# Database Schema — DDoS Attack Map

This document describes the SQLite database used by the DDoS Attack Map backend (`backend/database.py`).

## Overview

The database is stored at `data/attacks.db` (relative to the project root) and is opened with **WAL (Write-Ahead Logging)** mode for concurrent read performance.  It is managed by the `AttackDatabase` class which uses a thread-local connection pool so that each thread gets its own `sqlite3.Connection`.

Two tables are defined:

| Table | Purpose |
|---|---|
| `attacks` | One row per detected attack event |
| `attack_stats` | Pre-aggregated hourly statistics (populated externally) |

---

## Table: `attacks`

Primary store for every individual attack event that passes through the pipeline.

### Columns

| # | Column | Type | Nullable | Description | Example |
|---|---|---|---|---|---|
| 1 | `id` | `INTEGER` | No | Auto-incrementing primary key | `1` |
| 2 | `timestamp` | `TEXT` | No | UTC datetime in ISO-8601 format | `"2026-03-31T12:05:00"` |
| 3 | `source_ip` | `TEXT` | No | IPv4/IPv6 address of the attacker | `"45.33.32.156"` |
| 4 | `target_ip` | `TEXT` | Yes | IPv4/IPv6 address of the victim | `"8.8.8.8"` |
| 5 | `source_lat` | `REAL` | Yes | Latitude of the source IP | `37.3861` |
| 6 | `source_lng` | `REAL` | Yes | Longitude of the source IP | `-122.0839` |
| 7 | `source_country` | `TEXT` | Yes | Full country name of the source IP | `"United States"` |
| 8 | `source_city` | `TEXT` | Yes | City of the source IP | `"Mountain View"` |
| 9 | `target_lat` | `REAL` | Yes | Latitude of the target IP | `37.4056` |
| 10 | `target_lng` | `REAL` | Yes | Longitude of the target IP | `-122.0775` |
| 11 | `target_country` | `TEXT` | Yes | Full country name of the target IP | `"United States"` |
| 12 | `target_city` | `TEXT` | Yes | City of the target IP | `"Mountain View"` |
| 13 | `attack_type` | `TEXT` | No | Type of attack (SYN Flood, UDP Flood, etc.) | `"SYN Flood"` |
| 14 | `severity` | `TEXT` | Yes | Threat severity: `low`, `medium`, `high`, `critical`. Default: `medium` | `"high"` |
| 15 | `abuse_score` | `INTEGER` | Yes | AbuseIPDB confidence score 0–100. Default: `0` | `85` |
| 16 | `port` | `INTEGER` | Yes | Destination port number | `80` |
| 17 | `bandwidth_mbps` | `REAL` | Yes | Estimated attack bandwidth in Mbps. Default: `0` | `1500.0` |
| 18 | `protocol` | `TEXT` | Yes | Network protocol (TCP, UDP, ICMP, etc.) | `"TCP"` |
| 19 | `source` | `TEXT` | Yes | Data ingestion source. Default: `unknown` | `"pipeline"` |
| 20 | `raw_data` | `TEXT` | Yes | Full JSON payload of the original attack object | `"{\"id\": \"atk_...\", ...}"` |

> **Note:** `raw_data` is excluded from CSV exports to keep file sizes manageable.

### DDL

```sql
CREATE TABLE IF NOT EXISTS attacks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT    NOT NULL,
    source_ip       TEXT    NOT NULL,
    target_ip       TEXT,
    source_lat      REAL,
    source_lng      REAL,
    source_country  TEXT,
    source_city     TEXT,
    target_lat      REAL,
    target_lng      REAL,
    target_country  TEXT,
    target_city     TEXT,
    attack_type     TEXT    NOT NULL,
    severity        TEXT    DEFAULT 'medium',
    abuse_score     INTEGER DEFAULT 0,
    port            INTEGER,
    bandwidth_mbps  REAL    DEFAULT 0,
    protocol        TEXT,
    source          TEXT    DEFAULT 'unknown',
    raw_data        TEXT
);
```

---

## Table: `attack_stats`

Pre-aggregated hourly summary records.  Populated by background analytics jobs.

### Columns

| # | Column | Type | Nullable | Description | Example |
|---|---|---|---|---|---|
| 1 | `id` | `INTEGER` | No | Auto-incrementing primary key | `1` |
| 2 | `hour` | `TEXT` | No | UTC hour bucket `YYYY-MM-DD HH:00` (UNIQUE) | `"2026-03-31 12:00"` |
| 3 | `total_attacks` | `INTEGER` | Yes | Total attacks in this hour. Default: `0` | `142` |
| 4 | `unique_ips` | `INTEGER` | Yes | Unique source IPs in this hour. Default: `0` | `87` |
| 5 | `top_type` | `TEXT` | Yes | Most frequent attack type in this hour | `"SYN Flood"` |
| 6 | `top_country` | `TEXT` | Yes | Country with most attacks in this hour | `"China"` |
| 7 | `avg_abuse_score` | `REAL` | Yes | Average AbuseIPDB score in this hour. Default: `0` | `67.4` |
| 8 | `total_bandwidth_mbps` | `REAL` | Yes | Total bandwidth in Mbps for this hour. Default: `0` | `45000.0` |

### DDL

```sql
CREATE TABLE IF NOT EXISTS attack_stats (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    hour                  TEXT    NOT NULL UNIQUE,
    total_attacks         INTEGER DEFAULT 0,
    unique_ips            INTEGER DEFAULT 0,
    top_type              TEXT,
    top_country           TEXT,
    avg_abuse_score       REAL    DEFAULT 0,
    total_bandwidth_mbps  REAL    DEFAULT 0
);
```

---

## Indices

| Index name | Table | Column(s) | Purpose |
|---|---|---|---|
| `idx_attacks_timestamp` | `attacks` | `timestamp` | Fast range queries (last N hours, today, etc.) |
| `idx_attacks_source_ip` | `attacks` | `source_ip` | Lookup all attacks from a specific IP |
| `idx_attacks_type` | `attacks` | `attack_type` | Filter by attack type |
| `idx_attacks_severity` | `attacks` | `severity` | Filter by severity level |
| `idx_attacks_country` | `attacks` | `source_country` | Filter by origin country |
| `idx_stats_hour` | `attack_stats` | `hour` | Fast access to hourly buckets |

---

## Example Queries

### Select attacks by country

```sql
SELECT id, timestamp, source_ip, attack_type, severity
FROM attacks
WHERE source_country = 'China'
ORDER BY timestamp DESC
LIMIT 50;
```

### Select attacks by severity

```sql
SELECT id, timestamp, source_ip, source_country, attack_type, abuse_score
FROM attacks
WHERE severity = 'critical'
ORDER BY timestamp DESC
LIMIT 100;
```

### Timeline — attacks per hour for the last 24 hours

```sql
SELECT
    strftime('%Y-%m-%d %H:00', timestamp) AS hour,
    COUNT(*)                              AS total,
    COUNT(DISTINCT source_ip)             AS unique_ips
FROM attacks
WHERE timestamp >= datetime('now', '-24 hours')
GROUP BY hour
ORDER BY hour ASC;
```

### Top 10 source IPs by attack count

```sql
SELECT
    source_ip,
    source_country,
    COUNT(*)        AS total,
    MAX(abuse_score) AS max_abuse,
    MAX(timestamp)  AS last_seen
FROM attacks
GROUP BY source_ip
ORDER BY total DESC
LIMIT 10;
```

### Top countries of origin

```sql
SELECT
    source_country,
    COUNT(*)                     AS total,
    COUNT(DISTINCT source_ip)    AS unique_ips,
    AVG(abuse_score)             AS avg_abuse
FROM attacks
WHERE source_country IS NOT NULL
GROUP BY source_country
ORDER BY total DESC
LIMIT 10;
```

### Severity distribution

```sql
SELECT severity, COUNT(*) AS total
FROM attacks
GROUP BY severity
ORDER BY total DESC;
```

### Attacks in a specific time range

```sql
SELECT *
FROM attacks
WHERE timestamp BETWEEN '2026-03-31T00:00:00' AND '2026-03-31T23:59:59'
ORDER BY timestamp DESC;
```

### Full-text search across IP, country, and type

```sql
SELECT *
FROM attacks
WHERE source_ip    LIKE '%45.33%'
   OR source_country LIKE '%China%'
   OR attack_type  LIKE '%Flood%'
ORDER BY timestamp DESC
LIMIT 50;
```

---

## WAL Mode

The database is opened with:

```sql
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
```

**Benefits of WAL mode:**

- Multiple simultaneous readers are never blocked by a writer.
- Writes are faster because they do not require a full fsync on each transaction.
- The database remains accessible even during long write transactions.

**Side effects:**

- Two extra files are created alongside `attacks.db`: `attacks.db-wal` and `attacks.db-shm`.  These are safe to delete when the database is not open, but must never be removed while a process has the database open.
- A `VACUUM` is executed after bulk deletions (cleanup) to reclaim disk space and reset the WAL.

---

## Cleanup Policy

The `cleanup(days=30)` method removes all rows whose `timestamp` is older than the specified number of days (default: **30 days**):

```sql
DELETE FROM attacks WHERE timestamp < datetime('now', '-30 days');
```

The backend runs this automatically every 6 hours via the `db_cleanup_task` background coroutine.  After a deletion that removes at least one row, `VACUUM` is called to compact the file and rebuild the WAL.

The `attack_stats` table is **not** subject to automatic cleanup and must be maintained separately if needed.
