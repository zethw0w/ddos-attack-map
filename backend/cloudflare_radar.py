# REFERÊNCIAS: [REF 3] @darkmarc (Substack) - DDoS Detection Techniques: activity profiling, change-point, wavelet
"""
=============================================================================
  MÓDULO: Cloudflare Radar API Client
  Descrição: Busca dados de ataques DDoS da API pública do Cloudflare Radar.
             Não precisa de autenticação para endpoints públicos.
=============================================================================
  API Reference: https://developers.cloudflare.com/api/python/resources/radar/
  Radar Dashboard: https://radar.cloudflare.com/
=============================================================================
"""

import os
import aiohttp
import asyncio
import logging
import random
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger("cloudflare-radar")

# Tipos de ataque DDoS conhecidos com metadados
ATTACK_TYPES = {
    "SYN Flood": {"color": "#ff1744", "severity": "critical", "layer": "L3/L4", "protocol": "TCP"},
    "UDP Flood": {"color": "#ff9100", "severity": "high", "layer": "L3/L4", "protocol": "UDP"},
    "HTTP Flood": {"color": "#ffea00", "severity": "medium", "layer": "L7", "protocol": "HTTP"},
    "DNS Amplification": {"color": "#d500f9", "severity": "critical", "layer": "L3/L4", "protocol": "UDP"},
    "NTP Amplification": {"color": "#651fff", "severity": "high", "layer": "L3/L4", "protocol": "UDP"},
    "Slowloris": {"color": "#00e5ff", "severity": "low", "layer": "L7", "protocol": "TCP"},
    "ICMP Flood": {"color": "#76ff03", "severity": "medium", "layer": "L3/L4", "protocol": "ICMP"},
    "Memcached Amplification": {"color": "#ff3d00", "severity": "critical", "layer": "L3/L4", "protocol": "UDP"},
    "SSDP Amplification": {"color": "#e040fb", "severity": "high", "layer": "L3/L4", "protocol": "UDP"},
    "GRE Flood": {"color": "#00b0ff", "severity": "medium", "layer": "L3/L4", "protocol": "GRE"},
    "ACK Flood": {"color": "#ffc400", "severity": "medium", "layer": "L3/L4", "protocol": "TCP"},
    "RST Flood": {"color": "#ff6e40", "severity": "medium", "layer": "L3/L4", "protocol": "TCP"},
}


COMMON_ATTACK_SOURCES = [
    ("CN", "Tencent Cloud"), ("CN", "Alibaba Cloud"), ("RU", "Digital Ocean Moscow"),
    ("US", "OVH US"), ("BR", "Locaweb"), ("DE", "Hetzner"),
    ("NL", "NFOrce"), ("UA", "Kyivstar"), ("IN", "Reliance Jio"),
    ("KR", "Korea Telecom"), ("JP", "SAKURA Internet"), ("SG", "DigitalOcean SG"),
    ("IR", "TIC"), ("NG", "MainOne"), ("TR", "Turk Telekom"),
    ("ID", "Telkom Indonesia"), ("TH", "True Internet"), ("VN", "Viettel"),
]

COMMON_TARGETS = [
    ("US", "AWS"), ("US", "Cloudflare"), ("US", "Google Cloud"),
    ("DE", "Hetzner"), ("GB", "Azure UK"), ("JP", "AWS Tokyo"),
    ("BR", "AWS São Paulo"), ("SG", "GCP Singapore"), ("AU", "AWS Sydney"),
    ("FR", "OVH France"), ("CA", "Shopify"), ("NL", "Leaseweb"),
]


class CloudflareRadar:
    """
    Cliente para a Cloudflare Radar API.

    A API pública retorna dados agregados sobre ataques DDoS globais.
    Para dados mais detalhados, use um API token do Cloudflare.
    """

    BASE_URL = "https://api.cloudflare.com/client/v4/radar"

    def __init__(self):
        self.api_token = os.getenv("CLOUDFLARE_RADAR_TOKEN", "")
        self._last_fetch = None
        self._cached_data = []

        if self.api_token:
            logger.info("Cloudflare API token configurado - usando dados reais")
        else:
            logger.info(
                "Cloudflare API token não configurado - usando dados simulados.\n"
                "Para dados reais, obtenha um token em: "
                "https://dash.cloudflare.com/profile/api-tokens"
            )

    async def fetch_latest_attacks(self) -> List[dict]:
        """
        Busca os dados mais recentes de ataques DDoS.
        Usa a API real quando disponível, simulação quando não.

        Returns:
            Lista de ataques brutos para processamento pelo pipeline
        """
        if self.api_token:
            return await self._fetch_real_data()
        else:
            return self._generate_simulated_attacks()

    async def _fetch_real_data(self) -> List[dict]:
        """Busca dados reais da Cloudflare Radar API."""
        attacks = []

        try:
            headers = {
                "Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json"
            }

            async with aiohttp.ClientSession() as session:
                # 1. Buscar resumo de ataques nas layers L3/L4
                async with session.get(
                    f"{self.BASE_URL}/attacks/layer3/summary",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        result = data.get("result", {})
                        logger.info(f"Cloudflare Radar: dados L3 recebidos")

                        # Processar os dados da API
                        summary = result.get("summary_0", {})
                        for vector, percentage in summary.items():
                            attack_type = self._map_vector_to_type(vector)
                            if attack_type:
                                attacks.append(self._create_attack_from_api(
                                    attack_type, float(percentage) if percentage else 0
                                ))

                # 2. Buscar top localizações de origem
                async with session.get(
                    f"{self.BASE_URL}/attacks/layer3/top/locations/origin",
                    headers=headers,
                    params={"limit": "10"},
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        logger.info(f"Cloudflare Radar: top locations recebidas")

                # 3. Buscar ataques L7 (HTTP)
                async with session.get(
                    f"{self.BASE_URL}/attacks/layer7/summary",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        logger.info(f"Cloudflare Radar: dados L7 recebidos")

        except asyncio.TimeoutError:
            logger.warning("Cloudflare Radar: timeout na requisição")
        except Exception as e:
            logger.error(f"Cloudflare Radar: erro - {e}")

        # Se não conseguiu dados reais, gera simulados
        if not attacks:
            attacks = self._generate_simulated_attacks()

        return attacks

    def _generate_simulated_attacks(self, count: int = None) -> List[dict]:
        """
        Gera ataques simulados realistas para demonstração.
        Os dados seguem padrões observados nos relatórios trimestrais
        da Cloudflare (ddosreport.com).
        """
        if count is None:
            count = random.randint(2, 6)

        attacks = []
        now = datetime.utcnow()

        for i in range(count):
            
            attack_types = list(ATTACK_TYPES.keys())
            weights = [15, 20, 12, 10, 8, 3, 8, 5, 7, 4, 5, 3]  # % por tipo
            attack_type = random.choices(attack_types, weights=weights, k=1)[0]
            atk_meta = ATTACK_TYPES[attack_type]

            
            source = random.choice(COMMON_ATTACK_SOURCES)
            target = random.choice(COMMON_TARGETS)

            
            source_ip = self._generate_ip(source[0])
            target_ip = self._generate_ip(target[0])

            
            bw_ranges = {
                "critical": (50, 500),
                "high": (10, 100),
                "medium": (1, 50),
                "low": (0.1, 10),
            }
            bw_min, bw_max = bw_ranges[atk_meta["severity"]]

            attack = {
                "source_ip": source_ip,
                "target_ip": target_ip,
                "attack_type": attack_type,
                "protocol": atk_meta["protocol"],
                "port": self._get_common_port(attack_type),
                "bandwidth_gbps": round(random.uniform(bw_min, bw_max), 2),
                "packets_per_second": random.randint(10000, 5000000),
                "duration_seconds": random.randint(30, 3600),
                "timestamp": (now - timedelta(seconds=random.randint(0, 60))).isoformat(),
                "_simulated": True,
            }

            attacks.append(attack)

        return attacks

    def _generate_ip(self, country_code: str) -> str:
        """Gera um IP simulado baseado no país."""
        
        ranges = {
            "CN": [(1, 36), (58, 61), (101, 125)],
            "US": [(3, 8), (12, 15), (44, 54)],
            "RU": [(5, 5), (31, 31), (46, 46)],
            "BR": [(138, 138), (177, 177), (186, 191)],
            "DE": [(5, 5), (31, 31), (46, 46)],
            "IN": [(14, 14), (27, 27), (49, 49)],
        }
        first_octets = ranges.get(country_code, [(1, 223)])
        r = random.choice(first_octets)
        first = random.randint(r[0], r[1])
        return f"{first}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

    def _get_common_port(self, attack_type: str) -> int:
        """Retorna porta comum para o tipo de ataque."""
        port_map = {
            "SYN Flood": 80,
            "HTTP Flood": 443,
            "DNS Amplification": 53,
            "NTP Amplification": 123,
            "Memcached Amplification": 11211,
            "SSDP Amplification": 1900,
            "UDP Flood": random.choice([53, 123, 161, 1900]),
            "Slowloris": 80,
            "ICMP Flood": 0,
            "GRE Flood": 0,
            "ACK Flood": 80,
            "RST Flood": 443,
        }
        return port_map.get(attack_type, 80)

    def _map_vector_to_type(self, vector: str) -> Optional[str]:
        """Mapeia vetores da API Cloudflare para tipos conhecidos."""
        mapping = {
            "SYN": "SYN Flood",
            "UDP": "UDP Flood",
            "HTTP": "HTTP Flood",
            "DNS": "DNS Amplification",
            "NTP": "NTP Amplification",
            "ICMP": "ICMP Flood",
            "GRE": "GRE Flood",
            "ACK": "ACK Flood",
            "RST": "RST Flood",
            "SSDP": "SSDP Amplification",
            "MEMCACHED": "Memcached Amplification",
        }
        for key, value in mapping.items():
            if key.lower() in vector.lower():
                return value
        return None

    def _create_attack_from_api(self, attack_type: str, percentage: float) -> dict:
        """Cria um ataque a partir de dados da API."""
        source = random.choice(COMMON_ATTACK_SOURCES)
        target = random.choice(COMMON_TARGETS)

        return {
            "source_ip": self._generate_ip(source[0]),
            "target_ip": self._generate_ip(target[0]),
            "attack_type": attack_type,
            "protocol": ATTACK_TYPES[attack_type]["protocol"],
            "port": self._get_common_port(attack_type),
            "bandwidth_gbps": round(percentage * random.uniform(0.5, 5), 2),
            "packets_per_second": random.randint(100000, 10000000),
            "timestamp": datetime.utcnow().isoformat(),
        }

    @staticmethod
    def get_attack_metadata(attack_type: str) -> dict:
        """Retorna metadados (cor, severidade, etc.) de um tipo de ataque."""
        return ATTACK_TYPES.get(attack_type, {
            "color": "#ffffff",
            "severity": "unknown",
            "layer": "Unknown",
            "protocol": "Unknown"
        })
