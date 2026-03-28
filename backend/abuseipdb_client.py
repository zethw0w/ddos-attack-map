# REFERÊNCIAS: [REF 1] @vishnurg - Pipeline AbuseIPDB+GeoLite2 | [REF 2] @onmouse0ver - Automate Threat Analysis
"""
=============================================================================
  MÓDULO: AbuseIPDB Client
  Descrição: Consulta a API do AbuseIPDB para obter a reputação de IPs.
             Retorna abuse_confidence_score (0-100), total de reports,
             ISP e país de origem.
=============================================================================
  COMO USAR:
    1. Registre-se em https://www.abuseipdb.com/register
    2. Copie sua API key
    3. Coloque no arquivo .env: ABUSEIPDB_API_KEY=sua_chave
=============================================================================
"""

import os
import asyncio
import aiohttp
import time
import logging
from typing import Dict, Optional
from functools import lru_cache
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger("abuseipdb")


class AbuseIPDBClient:
    """
    Cliente assíncrono para a API do AbuseIPDB.

    Features:
    - Cache em memória para evitar consultas repetidas
    - Rate limiting automático (respeita o limite de 1000/dia do plano free)
    - Fallback gracioso quando a API não está disponível
    """

    BASE_URL = "https://api.abuseipdb.com/api/v2"

    def __init__(self):
        self.api_key = os.getenv("ABUSEIPDB_API_KEY", "")
        self._cache: Dict[str, dict] = {}
        self._cache_ttl: Dict[str, float] = {}
        self._cache_duration = 3600  # 1 hora de cache
        self._daily_requests = 0
        self._daily_limit = 950  # Margem de segurança (limite real: 1000)
        self._last_reset = time.time()

        if not self.api_key:
            logger.warning(
                "ABUSEIPDB_API_KEY não configurada! "
                "O sistema funcionará com dados simulados. "
                "Registre-se em https://www.abuseipdb.com/register"
            )

    def _is_rate_limited(self) -> bool:
        """Verifica se atingimos o limite diário."""
        # Reset diário
        if time.time() - self._last_reset > 86400:
            self._daily_requests = 0
            self._last_reset = time.time()
        return self._daily_requests >= self._daily_limit

    def _get_from_cache(self, ip: str) -> Optional[dict]:
        """Busca IP no cache se ainda válido."""
        if ip in self._cache:
            if time.time() - self._cache_ttl.get(ip, 0) < self._cache_duration:
                return self._cache[ip]
            else:
                del self._cache[ip]
                del self._cache_ttl[ip]
        return None

    def _set_cache(self, ip: str, data: dict):
        """Armazena resultado no cache."""
        self._cache[ip] = data
        self._cache_ttl[ip] = time.time()

        # Limita tamanho do cache
        if len(self._cache) > 10000:
            oldest = min(self._cache_ttl, key=self._cache_ttl.get)
            del self._cache[oldest]
            del self._cache_ttl[oldest]

    async def check_ip(self, ip: str, max_age_days: int = 90) -> dict:
        """
        Consulta a reputação de um IP no AbuseIPDB.

        Args:
            ip: Endereço IP para consultar (v4 ou v6)
            max_age_days: Período máximo dos reports (padrão: 90 dias)

        Returns:
            dict com:
                - abuse_confidence_score (0-100)
                - total_reports (int)
                - country_code (str)
                - isp (str)
                - usage_type (str)
                - is_whitelisted (bool)
                - last_reported_at (str)

        Exemplo de resposta:
            {
                "abuse_confidence_score": 85,
                "total_reports": 142,
                "country_code": "CN",
                "isp": "Tencent Cloud",
                "usage_type": "Data Center/Web Hosting",
                "is_whitelisted": False,
                "last_reported_at": "2025-01-15T10:30:00+00:00"
            }
        """
        # Verificar cache
        cached = self._get_from_cache(ip)
        if cached:
            return cached

        # Verificar se temos API key e não estamos limitados
        if not self.api_key or self._is_rate_limited():
            return self._generate_fallback(ip)

        try:
            async with aiohttp.ClientSession() as session:
                headers = {
                    "Key": self.api_key,
                    "Accept": "application/json"
                }
                params = {
                    "ipAddress": ip,
                    "maxAgeInDays": str(max_age_days),
                    "verbose": ""
                }

                async with session.get(
                    f"{self.BASE_URL}/check",
                    headers=headers,
                    params=params,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as response:
                    self._daily_requests += 1

                    if response.status == 200:
                        json_data = await response.json()
                        data = json_data.get("data", {})

                        result = {
                            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                            "total_reports": data.get("totalReports", 0),
                            "country_code": data.get("countryCode", ""),
                            "isp": data.get("isp", "Unknown"),
                            "usage_type": data.get("usageType", "Unknown"),
                            "is_whitelisted": data.get("isWhitelisted", False),
                            "last_reported_at": data.get("lastReportedAt", ""),
                            "domain": data.get("domain", ""),
                        }

                        self._set_cache(ip, result)
                        logger.debug(f"AbuseIPDB: {ip} -> score={result['abuse_confidence_score']}")
                        return result

                    elif response.status == 429:
                        logger.warning("AbuseIPDB: Rate limit atingido!")
                        self._daily_requests = self._daily_limit
                        return self._generate_fallback(ip)

                    else:
                        logger.error(f"AbuseIPDB: HTTP {response.status}")
                        return self._generate_fallback(ip)

        except asyncio.TimeoutError:
            logger.warning(f"AbuseIPDB: Timeout para IP {ip}")
            return self._generate_fallback(ip)
        except Exception as e:
            logger.error(f"AbuseIPDB: Erro - {e}")
            return self._generate_fallback(ip)

    async def get_blacklist(self, confidence_minimum: int = 90, limit: int = 100) -> list:
        """
        Obtém a blacklist de IPs maliciosos do AbuseIPDB.
        Útil para alimentar o mapa com IPs sabidamente maliciosos.

        Args:
            confidence_minimum: Score mínimo de confiança (padrão: 90)
            limit: Número máximo de IPs (padrão: 100)

        Returns:
            Lista de dicts com ip e abuse_confidence_score
        """
        if not self.api_key:
            logger.warning("API key não configurada para blacklist")
            return []

        try:
            async with aiohttp.ClientSession() as session:
                headers = {
                    "Key": self.api_key,
                    "Accept": "application/json"
                }
                params = {
                    "confidenceMinimum": str(confidence_minimum),
                    "limit": str(limit)
                }

                async with session.get(
                    f"{self.BASE_URL}/blacklist",
                    headers=headers,
                    params=params,
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:
                    if response.status == 200:
                        json_data = await response.json()
                        return json_data.get("data", [])
                    else:
                        logger.error(f"Blacklist: HTTP {response.status}")
                        return []

        except Exception as e:
            logger.error(f"Blacklist: Erro - {e}")
            return []

    def _generate_fallback(self, ip: str) -> dict:
        """
        Gera dados simulados quando a API não está disponível.
        Usa heurísticas básicas baseadas no IP.
        """
        import hashlib
        # Usa hash do IP para gerar scores determinísticos
        ip_hash = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)
        score = ip_hash % 101  # 0-100

        return {
            "abuse_confidence_score": score,
            "total_reports": (ip_hash % 500),
            "country_code": "",
            "isp": "Unknown (offline mode)",
            "usage_type": "Unknown",
            "is_whitelisted": False,
            "last_reported_at": "",
            "domain": "",
            "_simulated": True,
        }

    def get_cache_stats(self) -> dict:
        """Retorna estatísticas do cache."""
        return {
            "cached_ips": len(self._cache),
            "daily_requests": self._daily_requests,
            "daily_limit": self._daily_limit,
            "rate_limited": self._is_rate_limited(),
        }
