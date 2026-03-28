# REFERÊNCIAS: [REF 1] @vishnurg - Pipeline IP→lat/lng com geoip2.database.Reader + GeoLite2-City.mmdb
"""
=============================================================================
  MÓDULO: Geolocalização de IPs
  Descrição: Converte endereços IP em coordenadas geográficas usando
             o banco de dados MaxMind GeoLite2.
=============================================================================
  SETUP:
    1. Registre-se em https://www.maxmind.com/en/geolite2/signup
    2. Baixe o arquivo GeoLite2-City.mmdb
    3. Coloque em: data/GeoLite2-City.mmdb
    4. Instale: pip install geoip2
=============================================================================
"""

import os
import logging
import random
from typing import Dict, Optional

logger = logging.getLogger("geolocation")

# Tenta importar geoip2 (pode não estar instalado ainda)
try:
    import geoip2.database
    import geoip2.errors
    GEOIP2_AVAILABLE = True
except ImportError:
    GEOIP2_AVAILABLE = False
    logger.warning(
        "geoip2 não instalado. Execute: pip install geoip2\n"
        "O sistema usará geolocalização simulada."
    )


# Banco de localizações conhecidas para fallback
KNOWN_LOCATIONS = {
    "US": {"country": "United States", "lat": 37.09, "lng": -95.71,
           "cities": [
               {"city": "New York", "lat": 40.71, "lng": -74.01},
               {"city": "Los Angeles", "lat": 34.05, "lng": -118.24},
               {"city": "Chicago", "lat": 41.88, "lng": -87.63},
               {"city": "San Francisco", "lat": 37.77, "lng": -122.42},
               {"city": "Dallas", "lat": 32.78, "lng": -96.80},
           ]},
    "CN": {"country": "China", "lat": 35.86, "lng": 104.20,
           "cities": [
               {"city": "Beijing", "lat": 39.91, "lng": 116.40},
               {"city": "Shanghai", "lat": 31.23, "lng": 121.47},
               {"city": "Shenzhen", "lat": 22.54, "lng": 114.06},
               {"city": "Guangzhou", "lat": 23.13, "lng": 113.26},
           ]},
    "RU": {"country": "Russia", "lat": 61.52, "lng": 105.32,
           "cities": [
               {"city": "Moscow", "lat": 55.76, "lng": 37.62},
               {"city": "St. Petersburg", "lat": 59.93, "lng": 30.32},
           ]},
    "BR": {"country": "Brazil", "lat": -14.24, "lng": -51.93,
           "cities": [
               {"city": "São Paulo", "lat": -23.55, "lng": -46.63},
               {"city": "Rio de Janeiro", "lat": -22.91, "lng": -43.17},
               {"city": "Brasília", "lat": -15.79, "lng": -47.88},
           ]},
    "DE": {"country": "Germany", "lat": 51.17, "lng": 10.45,
           "cities": [
               {"city": "Berlin", "lat": 52.52, "lng": 13.41},
               {"city": "Frankfurt", "lat": 50.11, "lng": 8.68},
           ]},
    "GB": {"country": "United Kingdom", "lat": 55.38, "lng": -3.44,
           "cities": [
               {"city": "London", "lat": 51.51, "lng": -0.13},
               {"city": "Manchester", "lat": 53.48, "lng": -2.24},
           ]},
    "JP": {"country": "Japan", "lat": 36.20, "lng": 138.25,
           "cities": [
               {"city": "Tokyo", "lat": 35.68, "lng": 139.69},
               {"city": "Osaka", "lat": 34.69, "lng": 135.50},
           ]},
    "IN": {"country": "India", "lat": 20.59, "lng": 78.96,
           "cities": [
               {"city": "Mumbai", "lat": 19.08, "lng": 72.88},
               {"city": "Delhi", "lat": 28.61, "lng": 77.21},
               {"city": "Bangalore", "lat": 12.97, "lng": 77.59},
           ]},
    "KR": {"country": "South Korea", "lat": 35.91, "lng": 127.77,
           "cities": [
               {"city": "Seoul", "lat": 37.57, "lng": 126.98},
           ]},
    "AU": {"country": "Australia", "lat": -25.27, "lng": 133.78,
           "cities": [
               {"city": "Sydney", "lat": -33.87, "lng": 151.21},
               {"city": "Melbourne", "lat": -37.81, "lng": 144.96},
           ]},
    "FR": {"country": "France", "lat": 46.23, "lng": 2.21,
           "cities": [
               {"city": "Paris", "lat": 48.86, "lng": 2.35},
           ]},
    "NL": {"country": "Netherlands", "lat": 52.13, "lng": 5.29,
           "cities": [
               {"city": "Amsterdam", "lat": 52.37, "lng": 4.90},
           ]},
    "SG": {"country": "Singapore", "lat": 1.35, "lng": 103.82,
           "cities": [
               {"city": "Singapore", "lat": 1.35, "lng": 103.82},
           ]},
    "UA": {"country": "Ukraine", "lat": 48.38, "lng": 31.17,
           "cities": [
               {"city": "Kyiv", "lat": 50.45, "lng": 30.52},
           ]},
    "IR": {"country": "Iran", "lat": 32.43, "lng": 53.69,
           "cities": [
               {"city": "Tehran", "lat": 35.69, "lng": 51.39},
           ]},
    "NG": {"country": "Nigeria", "lat": 9.08, "lng": 8.68,
           "cities": [
               {"city": "Lagos", "lat": 6.52, "lng": 3.38},
           ]},
    "ZA": {"country": "South Africa", "lat": -30.56, "lng": 22.94,
           "cities": [
               {"city": "Johannesburg", "lat": -26.20, "lng": 28.05},
           ]},
    "TR": {"country": "Turkey", "lat": 38.96, "lng": 35.24,
           "cities": [
               {"city": "Istanbul", "lat": 41.01, "lng": 28.98},
           ]},
    "AE": {"country": "UAE", "lat": 23.42, "lng": 53.85,
           "cities": [
               {"city": "Dubai", "lat": 25.20, "lng": 55.27},
           ]},
    "CA": {"country": "Canada", "lat": 56.13, "lng": -106.35,
           "cities": [
               {"city": "Toronto", "lat": 43.65, "lng": -79.38},
               {"city": "Vancouver", "lat": 49.28, "lng": -123.12},
           ]},
}


class GeoLocator:
    """
    Localiza IPs geograficamente.
    Usa GeoLite2 quando disponível, fallback para dados simulados.
    """

    def __init__(self, db_path: str = None):
        self.reader = None
        self._cache: Dict[str, dict] = {}

        # Procura o banco de dados em locais comuns (Linux + Windows)
        search_paths = [
            db_path,
            "data/GeoLite2-City.mmdb",
            "../data/GeoLite2-City.mmdb",
            os.path.join("backend", "data", "GeoLite2-City.mmdb"),
            os.path.expanduser("~/GeoLite2-City.mmdb"),
            os.path.expanduser("~/Downloads/GeoLite2-City.mmdb"),
            # Windows paths
            os.path.join(os.environ.get("USERPROFILE", ""), "Downloads", "GeoLite2-City.mmdb"),
            os.path.join(os.environ.get("USERPROFILE", ""), "Desktop", "GeoLite2-City.mmdb"),
            # Linux paths
            "/usr/share/GeoIP/GeoLite2-City.mmdb",
        ]

        if GEOIP2_AVAILABLE:
            for path in search_paths:
                if path and os.path.exists(path):
                    try:
                        self.reader = geoip2.database.Reader(path)
                        logger.info(f"GeoLite2 carregado de: {path}")
                        break
                    except Exception as e:
                        logger.error(f"Erro ao carregar {path}: {e}")

        if not self.reader:
            logger.warning(
                "GeoLite2 não encontrado. Usando geolocalização simulada.\n"
                "Para dados reais, baixe de: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data"
            )

    def locate(self, ip: str) -> dict:
        """
        Geolocaliza um endereço IP.

        Args:
            ip: Endereço IPv4 ou IPv6

        Returns:
            dict com:
                - latitude (float)
                - longitude (float)
                - country (str)
                - country_code (str)
                - city (str)
                - timezone (str)

        Exemplo:
            >>> geolocator.locate("8.8.8.8")
            {
                "latitude": 37.751,
                "longitude": -97.822,
                "country": "United States",
                "country_code": "US",
                "city": "Unknown",
                "timezone": "America/Chicago"
            }
        """
        # Cache hit
        if ip in self._cache:
            return self._cache[ip]

        result = None

        # Tenta GeoLite2
        if self.reader:
            try:
                response = self.reader.city(ip)
                result = {
                    "latitude": response.location.latitude or 0,
                    "longitude": response.location.longitude or 0,
                    "country": response.country.name or "Unknown",
                    "country_code": response.country.iso_code or "??",
                    "city": response.city.name or "Unknown",
                    "timezone": response.location.time_zone or "",
                }
            except geoip2.errors.AddressNotFoundError:
                logger.debug(f"IP não encontrado no GeoLite2: {ip}")
            except Exception as e:
                logger.debug(f"Erro ao localizar {ip}: {e}")

        # Fallback: geolocalização simulada
        if result is None:
            result = self._simulate_location(ip)

        # Cache
        self._cache[ip] = result
        if len(self._cache) > 50000:
            # Remove metade do cache quando fica muito grande
            keys = list(self._cache.keys())[:25000]
            for k in keys:
                del self._cache[k]

        return result

    def _simulate_location(self, ip: str) -> dict:
        """
        Gera uma localização simulada baseada no IP.
        Usa o hash do IP para escolher um país/cidade determinístico.
        """
        import hashlib
        ip_hash = int(hashlib.md5(ip.encode()).hexdigest()[:8], 16)

        countries = list(KNOWN_LOCATIONS.keys())
        country_code = countries[ip_hash % len(countries)]
        country_data = KNOWN_LOCATIONS[country_code]

        cities = country_data["cities"]
        city_data = cities[ip_hash % len(cities)]

        # Adiciona pequena variação para não empilhar todos no mesmo ponto
        lat_offset = ((ip_hash % 100) - 50) * 0.01
        lng_offset = ((ip_hash % 100) - 50) * 0.01

        return {
            "latitude": city_data["lat"] + lat_offset,
            "longitude": city_data["lng"] + lng_offset,
            "country": country_data["country"],
            "country_code": country_code,
            "city": city_data["city"],
            "timezone": "",
            "_simulated": True,
        }

    def close(self):
        """Fecha o leitor do banco de dados."""
        if self.reader:
            self.reader.close()

    def __del__(self):
        self.close()
