"""
=============================================================================
  LIVE DDOS ATTACK MAP - Backend Server v2.0
  FastAPI + WebSocket + Threat Intelligence Pipeline + SQLite
=============================================================================
  Arquivo: backend/main.py
  Descrição: Servidor principal que orquestra todas as fontes de dados,
             processa ataques, persiste no SQLite e transmite via WebSocket.

  Novidades v2.0:
    - Persistência com SQLite (todos os ataques são salvos)
    - Endpoints de consulta histórica (/api/db/*)
    - Estatísticas agregadas do banco
    - Export CSV
    - Limpeza automática de registros antigos
=============================================================================
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request, Security, HTTPException, status, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.security import APIKeyHeader
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from pydantic import BaseModel, ValidationError
import asyncio
import ipaddress
import json
import logging
import os
from collections import deque
from datetime import datetime, timedelta
from typing import List, Optional

from abuseipdb_client import AbuseIPDBClient
from geolocation import GeoLocator
from cloudflare_radar import CloudflareRadar
from threat_classifier import ThreatClassifier
from database import AttackDatabase

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("ddos-map")

limiter = Limiter(key_func=get_remote_address)

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)

async def verify_api_key(api_key: str = Security(_API_KEY_HEADER)):
    """
    Verificação opcional de API key.
    Se API_SECRET_KEY não estiver configurada no .env, a auth é desabilitada
    (compatível com uso educacional/demo sem configuração extra).
    """
    expected = os.getenv("API_SECRET_KEY", "")
    if not expected:
        return
    if api_key != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key inválida. Configure X-API-Key no header.",
        )

class WSClientMessage(BaseModel):
    """Schema de mensagens enviadas pelo cliente via WebSocket."""
    type: str
    filter: Optional[str] = None

app = FastAPI(
    title="Live DDoS Attack Map API",
    description="""
## Backend do Mapa de Ataques DDoS em Tempo Real

Pipeline de 6 camadas: **Ingestão → Enriquecimento → Geolocalização → Classificação ML → Streaming → Visualização**

### Fontes de dados
- **Cloudflare Radar API** — estatísticas globais de ataques DDoS (L3/L4/L7)
- **AbuseIPDB API** — score de reputação de IPs (0-100)
- **MaxMind GeoLite2** — geolocalização de IPs (cidade, país, coordenadas)
- **Cowrie Honeypot** — captura de brute force SSH/Telnet
- **Scapy Packet Sniffer** — detecção de SYN/UDP/ICMP/DNS Flood

### Machine Learning
- Classificador **GradientBoosting** treinado com scikit-learn
- Abordagem híbrida: ML + regras como fallback
- Features: abuse_score, total_reports, country_risk, port

### Banco de Dados
- **SQLite** com persistência automática de todos os ataques
- Consultas por período, IP, país, tipo e severidade
- Estatísticas agregadas e export CSV
- Limpeza automática de registros > 30 dias

### MITRE ATT&CK
Cada ataque é mapeado para uma técnica MITRE ATT&CK (ex: SYN Flood → T1498.001)

### Referências
14 fontes acadêmicas (8 Medium + 6 Substack) documentadas em [docs/REFERENCES.md](docs/REFERENCES.md)
    """,
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_tags=[
        {"name": "Real-time", "description": "Ataques em tempo real (memória). Dados da sessão atual do servidor."},
        {"name": "Database", "description": "Consultas ao banco SQLite. Dados persistidos entre sessões."},
        {"name": "Analytics", "description": "Rankings, tendências e estatísticas agregadas do banco."},
        {"name": "Export", "description": "Exportação de dados em CSV."},
        {"name": "Ingest", "description": "Receber ataques de fontes externas (honeypot, sniffer)."},
    ]
)

_raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173")
ALLOWED_ORIGINS = [o.strip() for o in _raw_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

abuse_client = AbuseIPDBClient()
geolocator = GeoLocator()
cloudflare = CloudflareRadar()
classifier = ThreatClassifier()
db = AttackDatabase()

class ConnectionManager:
    """
    Gerencia múltiplas conexões WebSocket simultaneamente.
    Permite broadcast de ataques para todos os clientes conectados.
    """
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.attack_history: deque = deque(maxlen=500)
        self.stats = {
            "total_attacks": 0,
            "active_connections": 0,
            "attacks_per_minute": 0,
            "top_source_countries": {},
            "top_target_countries": {},
            "attack_types": {},
            "total_bandwidth_gbps": 0,
        }

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        self.stats["active_connections"] = len(self.active_connections)
        logger.info(f"Nova conexão WebSocket. Total: {len(self.active_connections)}")

        if self.attack_history:
            try:
                await websocket.send_json({
                    "type": "history",
                    "data": list(self.attack_history)[-50:]
                })
            except Exception as e:
                logger.warning(f"Falha ao enviar histórico para novo cliente: {type(e).__name__}: {e}")

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        self.stats["active_connections"] = len(self.active_connections)
        logger.info(f"Conexão WebSocket encerrada. Total: {len(self.active_connections)}")

    async def broadcast_attack(self, attack: dict):
        """Envia um ataque para todos os clientes conectados e salva no banco."""
        self.attack_history.append(attack)

        self._update_stats(attack)

        try:
            db.save_attack({
                "timestamp": attack.get("timestamp"),
                "source_ip": attack.get("source", {}).get("ip", ""),
                "target_ip": attack.get("target", {}).get("ip", ""),
                "source_lat": attack.get("source", {}).get("latitude"),
                "source_lng": attack.get("source", {}).get("longitude"),
                "source_country": attack.get("source", {}).get("country"),
                "source_city": attack.get("source", {}).get("city"),
                "target_lat": attack.get("target", {}).get("latitude"),
                "target_lng": attack.get("target", {}).get("longitude"),
                "target_country": attack.get("target", {}).get("country"),
                "target_city": attack.get("target", {}).get("city"),
                "attack_type": attack.get("attack_type", "Unknown"),
                "severity": attack.get("severity", "medium"),
                "abuse_score": attack.get("abuse_score", 0),
                "port": attack.get("port"),
                "bandwidth_mbps": attack.get("bandwidth_gbps", 0) * 1000,
                "protocol": attack.get("protocol"),
                "source": "pipeline",
            })
        except Exception as e:
            logger.error(f"Erro ao salvar no banco: {e}")

        message = json.dumps({
            "type": "attack",
            "data": attack,
            "stats": self.stats
        }, default=str)

        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception as e:
                logger.warning(f"WebSocket desconectado durante broadcast: {type(e).__name__}: {e}")
                disconnected.append(connection)

        for conn in disconnected:
            self.active_connections.remove(conn)

    def _update_stats(self, attack: dict):
        self.stats["total_attacks"] += 1

        src_country = attack.get("source", {}).get("country_code", "??")
        tgt_country = attack.get("target", {}).get("country_code", "??")

        self.stats["top_source_countries"][src_country] = \
            self.stats["top_source_countries"].get(src_country, 0) + 1
        self.stats["top_target_countries"][tgt_country] = \
            self.stats["top_target_countries"].get(tgt_country, 0) + 1

        atk_type = attack.get("attack_type", "Unknown")
        self.stats["attack_types"][atk_type] = \
            self.stats["attack_types"].get(atk_type, 0) + 1

        self.stats["total_bandwidth_gbps"] += attack.get("bandwidth_gbps", 0)


manager = ConnectionManager()


MITRE_MAP = {
    "SYN Flood":         {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "UDP Flood":         {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "ICMP Flood":        {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "RST Flood":         {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "GRE Flood":         {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "DNS Flood":         {"id": "T1498.001", "tactic": "Impact", "name": "Direct Network Flood"},
    "DNS Amplification": {"id": "T1498.002", "tactic": "Impact", "name": "Reflection Amplification"},
    "NTP Amplification": {"id": "T1498.002", "tactic": "Impact", "name": "Reflection Amplification"},
    "Memcached":         {"id": "T1498.002", "tactic": "Impact", "name": "Reflection Amplification"},
    "SSDP Amplification":{"id": "T1498.002", "tactic": "Impact", "name": "Reflection Amplification"},
    "HTTP Flood":        {"id": "T1499.002", "tactic": "Impact", "name": "Service Exhaustion Flood"},
    "Slowloris":         {"id": "T1499.001", "tactic": "Impact", "name": "OS Exhaustion Flood"},
    "SSH Brute Force":   {"id": "T1110.001", "tactic": "Credential Access", "name": "Password Guessing"},
    "SSH Brute Force (Success)": {"id": "T1110.001", "tactic": "Credential Access", "name": "Password Guessing"},
    "Post-Exploitation Command": {"id": "T1059.004", "tactic": "Execution", "name": "Unix Shell"},
    "Port Scan":         {"id": "T1046",     "tactic": "Discovery", "name": "Network Service Scanning"},
}
MITRE_DEFAULT = {"id": "T1498", "tactic": "Impact", "name": "Network Denial of Service"}

def get_mitre_mapping(attack_type: str) -> dict:
    """Mapeia o tipo de ataque para a técnica MITRE ATT&CK correspondente."""
    if not attack_type:
        return MITRE_DEFAULT
    for key, val in MITRE_MAP.items():
        if key.lower() in attack_type.lower():
            return val
    return MITRE_DEFAULT


def is_valid_ip(ip: str) -> bool:
    """Verifica se uma string é um endereço IPv4 ou IPv6 válido."""
    if not ip:
        return False
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


async def process_attack(raw_data: dict) -> dict:
    """
    Pipeline completo de processamento:
    1. Geolocalização do IP
    2. Consulta de reputação (AbuseIPDB)
    3. Classificação ML
    4. Mapeamento MITRE ATT&CK
    5. Montagem do objeto de ataque
    """
    source_ip = raw_data.get("source_ip", "")
    target_ip = raw_data.get("target_ip", "")

    if not is_valid_ip(source_ip):
        source_ip = "0.0.0.0"
    if not is_valid_ip(target_ip):
        target_ip = "0.0.0.0"

    source_geo = geolocator.locate(source_ip)
    target_geo = geolocator.locate(target_ip)

    abuse_data = await abuse_client.check_ip(source_ip)

    threat_prediction = classifier.predict({
        "abuse_score": abuse_data.get("abuse_confidence_score", 0),
        "total_reports": abuse_data.get("total_reports", 0),
        "country_code": source_geo.get("country_code", ""),
        "port": raw_data.get("port", 80),
    })

    attack_type = raw_data.get("attack_type", "Unknown")
    mitre = get_mitre_mapping(attack_type)

    attack = {
        "id": f"atk_{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}",
        "timestamp": datetime.utcnow().isoformat(),
        "source": {
            "ip": source_ip,
            "latitude": source_geo.get("latitude", 0),
            "longitude": source_geo.get("longitude", 0),
            "country": source_geo.get("country", "Unknown"),
            "country_code": source_geo.get("country_code", "??"),
            "city": source_geo.get("city", "Unknown"),
            "isp": abuse_data.get("isp", "Unknown"),
        },
        "target": {
            "ip": target_ip,
            "latitude": target_geo.get("latitude", 0),
            "longitude": target_geo.get("longitude", 0),
            "country": target_geo.get("country", "Unknown"),
            "country_code": target_geo.get("country_code", "??"),
            "city": target_geo.get("city", "Unknown"),
        },
        "attack_type": attack_type,
        "severity": threat_prediction.get("severity", "medium"),
        "confidence": threat_prediction.get("confidence", 50),
        "bandwidth_gbps": raw_data.get("bandwidth_gbps", 0),
        "port": raw_data.get("port", 0),
        "protocol": raw_data.get("protocol", "TCP"),
        "abuse_score": abuse_data.get("abuse_confidence_score", 0),
        "total_reports": abuse_data.get("total_reports", 0),
        "mitre": mitre,
        "model_used": threat_prediction.get("model_used", "unknown"),
    }

    return attack


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def root():
    return """
    <html>
        <head>
            <title>DDoS Attack Map API</title>
            <style>
                body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0a0f1c; color: #c0ccdd; margin: 0; padding: 40px; }
                h1 { color: #4fc3f7; font-size: 24px; }
                h2 { color: #8899aa; font-size: 16px; margin-top: 30px; }
                a { color: #4fc3f7; text-decoration: none; }
                a:hover { text-decoration: underline; }
                .endpoint { background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 12px 16px; margin: 6px 0; }
                .method { font-weight: 700; font-size: 12px; padding: 2px 8px; border-radius: 4px; margin-right: 8px; }
                .get { background: #0f6e56; color: #e1f5ee; }
                .post { background: #854f0b; color: #faeeda; }
                .path { font-family: monospace; color: #e0e6ed; }
                .desc { color: #667788; font-size: 13px; margin-top: 4px; }
                .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; }
                .live { background: rgba(76,175,80,0.15); color: #4caf50; }
            </style>
        </head>
        <body>
            <h1>Live DDoS Attack Map — API Backend v2.0</h1>
            <p><span class="badge live">● ONLINE</span> &nbsp; <a href="/docs">Swagger UI (docs)</a> &nbsp;|&nbsp; <a href="/redoc">ReDoc</a></p>
            <p style="color:#556">WebSocket: ws://localhost:8000/ws/attacks &nbsp;|&nbsp; Frontend: http://localhost:5173</p>

            <h2>Real-time (memória da sessão)</h2>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/stats</span><div class="desc">Estatísticas combinadas (memória + banco)</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/attacks/recent?limit=50</span><div class="desc">Últimos ataques da sessão atual</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/attacks/by-country/{code}</span><div class="desc">Filtrar por país (ex: CN, RU, US)</div></div>

            <h2>Ingestão (honeypot, sniffer)</h2>
            <div class="endpoint"><span class="method post">POST</span><span class="path">/api/attacks/report</span><div class="desc">Receber ataque de fonte externa</div></div>

            <h2>Banco de Dados (SQLite persistido)</h2>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/attacks?country=China&severity=critical</span><div class="desc">Busca avançada com filtros</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/stats</span><div class="desc">Top IPs, países, tipos, severidade</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/timeline?hours=24</span><div class="desc">Ataques por hora (para gráficos)</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/top/ips</span><div class="desc">Ranking de IPs atacantes</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/top/countries</span><div class="desc">Ranking de países de origem</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/top/types</span><div class="desc">Ranking de tipos de ataque + MITRE ATT&CK</div></div>
            <div class="endpoint"><span class="method get">GET</span><span class="path">/api/db/export</span><div class="desc">Download CSV de todos os ataques</div></div>
        </body>
    </html>
    """


@app.get("/api/stats", tags=["Real-time"])
async def get_stats():
    """
    **Estatísticas gerais do sistema (memória + banco)**

    Retorna dados combinados do pipeline em tempo real e do banco SQLite:
    - `realtime`: contadores da sessão atual (total de ataques, bandwidth, países, tipos)
    - `database`: dados persistidos (total histórico, IPs únicos, ataques hoje/última hora)
    - `active_connections`: quantos clientes WebSocket estão conectados
    - `db_size`: tamanho atual do banco de dados

    **Uso:** monitorar a saúde do sistema e volume de ataques.
    """
    db_stats = db.get_stats()
    return {
        "status": "online",
        "version": "2.0.0",
        "realtime": manager.stats,
        "database": db_stats,
        "active_connections": len(manager.active_connections),
        "history_size": len(manager.attack_history),
        "db_size": db.get_db_size(),
    }


@app.get("/api/attacks/recent", tags=["Real-time"])
async def get_recent_attacks(limit: int = 50):
    """
    **Últimos ataques da sessão atual (memória)**

    Retorna os ataques mais recentes processados pelo pipeline nesta sessão.
    Estes dados estão na memória RAM e são perdidos quando o servidor reinicia.

    - `limit`: quantos ataques retornar (padrão: 50)

    **Cada ataque contém:** IP de origem/destino, geolocalização, tipo, severidade, abuse_score, MITRE ATT&CK ID, bandwidth.

    **Nota:** Para dados persistidos entre sessões, use `/api/db/attacks`.
    """
    return {
        "attacks": list(manager.attack_history)[-limit:],
        "total": len(manager.attack_history),
    }


@app.get("/api/attacks/by-country/{country_code}", tags=["Real-time"])
async def get_attacks_by_country(country_code: str):
    """
    **Filtra ataques por país de origem (memória)**

    - `country_code`: código ISO do país (ex: CN, RU, US, BR, DE)

    Retorna todos os ataques desta sessão originados do país especificado.

    **Exemplo:** `/api/attacks/by-country/CN` → ataques vindos da China.
    """
    filtered = [
        a for a in manager.attack_history
        if a.get("source", {}).get("country_code", "").upper() == country_code.upper()
    ]
    return {"country": country_code, "attacks": filtered, "count": len(filtered)}


@app.post("/api/attacks/report", tags=["Ingest"])
@limiter.limit("30/minute")
async def report_attack(
    request: Request,
    attack_data: dict,
    _: None = Depends(verify_api_key),
):
    """
    **Receber ataque de fonte externa (honeypot, sniffer, etc)**

    Endpoint para ingestão de ataques detectados por módulos externos.
    O ataque passa pelo pipeline completo: geolocalização → AbuseIPDB → ML → WebSocket → SQLite.

    **Rate limit:** 30 requisições/minuto por IP.

    **Auth (opcional):** Configure `API_SECRET_KEY` no `.env` e envie `X-API-Key: <chave>` no header.
    Se `API_SECRET_KEY` não estiver configurada, a autenticação é desabilitada.

    **Body JSON esperado:**
    ```json
    {
      "source_ip": "45.33.32.156",
      "target_ip": "8.8.8.8",
      "attack_type": "SYN Flood",
      "port": 80,
      "protocol": "TCP",
      "bandwidth_gbps": 1.5
    }
    ```

    **Usado por:** `honeypot_feed.py`, `packet_sniffer.py`, ou qualquer script externo.
    """
    try:
        processed = await process_attack(attack_data)
        await manager.broadcast_attack(processed)
        return {"status": "ok", "attack_id": processed["id"]}
    except Exception as e:
        logger.error(f"Erro ao processar ataque: {e}")
        return {"status": "error", "message": str(e)}


@app.get("/api/db/attacks", tags=["Database"])
async def db_get_attacks(
    limit: int = Query(50, ge=1, le=1000),
    country: Optional[str] = None,
    attack_type: Optional[str] = None,
    severity: Optional[str] = None,
    ip: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    q: Optional[str] = None,
):
    """
    Consulta ataques no banco com filtros.

    Exemplos:
      /api/db/attacks?country=China&limit=20
      /api/db/attacks?severity=critical&attack_type=SYN
      /api/db/attacks?ip=45.33.32.156
      /api/db/attacks?start=2026-03-26T00:00:00&end=2026-03-27T00:00:00
      /api/db/attacks?q=Flood
    """
    if ip:
        return {"attacks": db.get_by_ip(ip, limit), "filter": "ip", "value": ip}

    results = db.search(
        query=q,
        country=country,
        attack_type=attack_type,
        severity=severity,
        start=start,
        end=end,
        limit=limit,
    )
    return {"attacks": results, "count": len(results)}


@app.get("/api/db/stats", tags=["Analytics"])
async def db_get_stats():
    """
    **Estatísticas completas do banco de dados**

    Retorna análise agregada de TODOS os ataques persistidos:
    - `overview`: total de ataques, IPs únicos, ataques hoje, ataques na última hora
    - `top_ips`: ranking dos 10 IPs mais ativos com abuse_score máximo
    - `top_countries`: ranking dos 10 países com mais ataques e IPs únicos
    - `top_attack_types`: ranking dos tipos de ataque mais frequentes
    - `severity_distribution`: contagem por nível de severidade (low/medium/high/critical)

    **Uso:** alimentar dashboards, gerar relatórios, identificar padrões.
    """
    return {
        "overview": db.get_stats(),
        "top_ips": db.get_top_source_ips(10),
        "top_countries": db.get_top_countries(10),
        "top_attack_types": db.get_top_attack_types(10),
        "severity_distribution": db.get_severity_distribution(),
        "db_size": db.get_db_size(),
    }


@app.get("/api/db/timeline", tags=["Analytics"])
async def db_get_timeline(hours: int = Query(24, ge=1, le=168)):
    """
    **Ataques por hora (para gráficos de tendência)**

    Retorna a contagem de ataques agrupada por hora, ideal para gráficos de linha/barra.
    - `hours`: quantas horas para trás consultar (padrão: 24, máximo: 168 = 7 dias)

    **Cada ponto contém:** hora, total de ataques, IPs únicos naquela hora.

    **Uso:** gráfico de tendência no dashboard, identificar horários de pico.
    """
    return {"timeline": db.get_timeline(hours), "hours": hours}


@app.get("/api/db/top/ips", tags=["Analytics"])
async def db_top_ips(limit: int = Query(10, ge=1, le=100)):
    """
    **Ranking dos IPs mais ativos**

    Retorna os IPs que mais atacaram, com: contagem total, abuse_score máximo, país de origem e última vez visto.

    **Uso:** identificar atacantes persistentes, criar blocklists.
    """
    return {"top_ips": db.get_top_source_ips(limit)}


@app.get("/api/db/top/countries", tags=["Analytics"])
async def db_top_countries(limit: int = Query(10, ge=1, le=50)):
    """
    **Ranking dos países de origem**

    Retorna os países com mais ataques, incluindo: contagem total, IPs únicos e abuse_score médio.

    **Uso:** análise geopolítica de ameaças, relatórios de threat intelligence.
    """
    return {"top_countries": db.get_top_countries(limit)}


@app.get("/api/db/top/types", tags=["Analytics"])
async def db_top_types(limit: int = Query(10, ge=1, le=50)):
    """
    **Ranking dos tipos de ataque**

    Retorna os tipos de ataque mais frequentes (SYN Flood, UDP Flood, SSH Brute Force, etc).

    Cada tipo é mapeado para uma técnica MITRE ATT&CK no frontend:
    - SYN/UDP/ICMP Flood → T1498.001 (Direct Network Flood)
    - DNS/NTP Amplification → T1498.002 (Reflection Amplification)
    - SSH Brute Force → T1110.001 (Password Guessing)
    - HTTP Flood → T1499.002 (Service Exhaustion Flood)
    """
    return {"top_types": db.get_top_attack_types(limit)}


@app.get("/api/db/export", tags=["Export"])
async def db_export():
    """
    **Exportar ataques para CSV**

    Gera um arquivo CSV com todos os ataques do banco (até 10.000 registros).
    O download inicia automaticamente no navegador.

    **Campos incluídos:** timestamp, source_ip, target_ip, coordenadas, país, cidade, tipo, severidade, abuse_score, porta, protocolo.

    **Uso:** análise em Excel/Jupyter, relatórios, compartilhar com equipe.
    """
    export_dir = os.path.join(os.path.dirname(__file__), "..", "captures")
    os.makedirs(export_dir, exist_ok=True)
    filepath = os.path.join(
        export_dir,
        f"attacks_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    result = db.export_csv(filepath)
    if result:
        return FileResponse(
            result,
            media_type="text/csv",
            filename=os.path.basename(result)
        )
    return {"status": "empty", "message": "Nenhum ataque para exportar"}


@app.get("/api/ml/info", tags=["Analytics"])
async def ml_model_info():
    """
    **Informações sobre os modelos ML carregados**

    Mostra quais modelos estão ativos, suas acurácias e classes suportadas.

    **Modelos disponíveis:**
    - **CIC Binary** (99.65%): Detecção BENIGN vs DDoS
    - **CIC Multi-class** (94.03%): Classificação em 11 tipos de ataque
    - **IP Classifier**: Scoring por AbuseIPDB features (fallback)
    - **Rules**: Heurísticas baseadas em regras (sempre disponível)

    **Dataset:** CIC-DDoS2019 — University of New Brunswick (Sharafaldin et al., 2019)
    """
    return classifier.get_model_info()


@app.post("/api/ml/predict-flow", tags=["Analytics"])
async def ml_predict_flow(flow_data: dict):
    """
    **Classificar tráfego de rede com modelo CIC-DDoS2019**

    Envia features de tráfego extraídas com CICFlowMeter e recebe a classificação.
    O pipeline usa dois modelos em cascata:
    1. Binário (99.65%): É ataque?
    2. Multi-classe (94.03%): Qual tipo?

    **Body JSON:** dict com as 77 features do CICFlowMeter
    (Flow Duration, Total Fwd Packets, Fwd Packet Length Mean, SYN Flag Count, etc)
    """
    result = classifier.predict_flow(flow_data)
    return result


@app.websocket("/ws/attacks")
async def websocket_attacks(websocket: WebSocket):
    """
    Endpoint WebSocket principal.
    Clientes se conectam aqui para receber ataques em tempo real.
    """
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()

            try:
                message = WSClientMessage.model_validate_json(data)
            except ValidationError:
                await websocket.send_json({
                    "type": "error",
                    "message": "Formato inválido. Esperado: {\"type\": \"get_stats\" | \"get_db_stats\" | \"filter\"}"
                })
                continue

            if message.type == "filter":
                logger.info(f"Filtro recebido: {message.filter}")

            elif message.type == "get_stats":
                await websocket.send_json({
                    "type": "stats",
                    "data": manager.stats
                })

            elif message.type == "get_db_stats":
                await websocket.send_json({
                    "type": "db_stats",
                    "data": db.get_stats()
                })

    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"Erro no WebSocket: {e}")
        manager.disconnect(websocket)


async def cloudflare_feed():
    """
    Task em background que consulta a Cloudflare Radar API
    periodicamente e alimenta o mapa com dados reais.
    """
    logger.info("Iniciando feed da Cloudflare Radar...")
    while True:
        try:
            attacks = await cloudflare.fetch_latest_attacks()
            for raw_attack in attacks:
                processed = await process_attack(raw_attack)
                await manager.broadcast_attack(processed)
                await asyncio.sleep(0.5)
        except Exception as e:
            logger.error(f"Erro no feed Cloudflare: {e}")

        await asyncio.sleep(30)


async def db_cleanup_task():
    """Limpeza periódica do banco (remove registros > 30 dias)."""
    while True:
        await asyncio.sleep(3600 * 6)
        try:
            deleted = db.cleanup(days=30)
            if deleted > 0:
                logger.info(f"Limpeza automática: {deleted} registros removidos")
        except Exception as e:
            logger.error(f"Erro na limpeza: {e}")


@app.on_event("startup")
async def startup_event():
    """Inicia tasks em background quando o servidor sobe."""
    logger.info("=" * 60)
    logger.info("  LIVE DDOS ATTACK MAP v2.0 - Servidor Iniciado")
    logger.info("=" * 60)
    logger.info(f"  API Docs:   http://localhost:8000/docs")
    logger.info(f"  WebSocket:  ws://localhost:8000/ws/attacks")
    logger.info(f"  Database:   {db.db_path} ({db.get_db_size()})")
    logger.info("=" * 60)

    asyncio.create_task(cloudflare_feed())

    asyncio.create_task(db_cleanup_task())


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
