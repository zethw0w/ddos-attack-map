# REFERÊNCIAS: [REF 3] @darkmarc (Substack) - Activity Profiling para detecção DDoS | [REF 10] @genrunic - DDoS Detection com Scapy
"""
=============================================================================
  MÓDULO: Packet Sniffer com Detecção de DDoS
  Descrição: Captura e analisa pacotes de rede em tempo real.
             Detecta padrões de DDoS e envia alertas para o Attack Map.
=============================================================================
  ATENÇÃO LEGAL:
    Execute APENAS na sua própria rede ou em ambiente de laboratório.
    Capturar tráfego de rede de terceiros sem autorização é ILEGAL.
=============================================================================
  REQUER ROOT/SUDO para captura de pacotes:
    sudo python packet_sniffer.py
=============================================================================
"""

import time
import json
import asyncio
import argparse
import logging
import os
import signal
import sys
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from typing import Dict, Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("packet-sniffer")

# Tenta importar scapy
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, wrpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.error(
        "Scapy não instalado! Execute:\n"
        "  pip install scapy\n"
        "  # No Linux, também pode precisar de:\n"
        "  sudo apt install python3-scapy"
    )


class PacketSniffer:
    """
    Sniffer de rede com detecção de DDoS em tempo real.

    Funcionalidades:
    - Captura de pacotes TCP, UDP e ICMP
    - Detecção de SYN Flood (muitos SYN sem ACK)
    - Detecção de UDP Flood (volume anormal de UDP)
    - Detecção de ICMP Flood (volume anormal de ping)
    - Detecção de DNS Amplification (respostas DNS grandes)
    - Rate tracking por IP de origem
    - Exportação de capturas suspeitas para PCAP
    - Envio de alertas para o Attack Map
    """

    def __init__(
        self,
        interface: str = None,
        api_url: str = "http://localhost:8000",
        threshold_pps: int = 100,     # Pacotes por segundo para alerta
        threshold_syn: int = 50,       # SYN por segundo para alerta
        pcap_dir: str = "captures",
    ):
        self.interface = interface
        self.api_url = api_url
        self.threshold_pps = threshold_pps
        self.threshold_syn = threshold_syn
        self.pcap_dir = pcap_dir
        self.running = True

        # Contadores por IP (janela deslizante de 10s)
        self.ip_packets = defaultdict(list)      # {ip: [timestamps]}
        self.ip_syn = defaultdict(list)           # SYN packets
        self.ip_udp = defaultdict(list)            # UDP packets
        self.ip_icmp = defaultdict(list)           # ICMP packets
        self.ip_dns_responses = defaultdict(list)  # DNS response sizes

        # Estatísticas globais
        self.stats = {
            "total_packets": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "icmp_packets": 0,
            "dns_packets": 0,
            "alerts": 0,
            "unique_sources": set(),
            "start_time": datetime.utcnow(),
        }

        # Buffer de pacotes suspeitos para PCAP
        self.suspicious_packets = []

        # Alertas ativos (para não duplicar)
        self.active_alerts: Dict[str, datetime] = {}
        self.alert_cooldown = 30  # segundos entre alertas do mesmo IP

        os.makedirs(pcap_dir, exist_ok=True)

    def start(self):
        """Inicia a captura de pacotes."""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy não disponível. Abortando.")
            return

        # Verificar permissões
        if os.geteuid() != 0:
            logger.error(
                "Este script precisa de permissão root para capturar pacotes.\n"
                "Execute com: sudo python packet_sniffer.py"
            )
            return

        logger.info("=" * 60)
        logger.info("  PACKET SNIFFER - Detecção de DDoS")
        logger.info("=" * 60)
        logger.info(f"  Interface:     {self.interface or 'todas'}")
        logger.info(f"  Threshold PPS: {self.threshold_pps}")
        logger.info(f"  Threshold SYN: {self.threshold_syn}")
        logger.info(f"  API:           {self.api_url}")
        logger.info(f"  PCAPs:         {self.pcap_dir}/")
        logger.info("=" * 60)
        logger.info("Capturando pacotes... (Ctrl+C para parar)")

        # Handler para Ctrl+C
        signal.signal(signal.SIGINT, self._signal_handler)

        try:
            sniff(
                iface=self.interface,
                prn=self._analyze_packet,
                store=False,
                stop_filter=lambda _: not self.running,
            )
        except PermissionError:
            logger.error("Sem permissão. Execute com sudo.")
        except Exception as e:
            logger.error(f"Erro na captura: {e}")
        finally:
            self._print_summary()

    def _analyze_packet(self, packet):
        """
        Callback chamado para cada pacote capturado.
        Analisa o pacote e verifica padrões de ataque.
        """
        if not packet.haslayer(IP):
            return

        now = time.time()
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        self.stats["total_packets"] += 1
        self.stats["unique_sources"].add(src_ip)

        # Registrar pacote
        self.ip_packets[src_ip].append(now)

        # ─── Análise por protocolo ─────────────────────────────────

        if packet.haslayer(TCP):
            self.stats["tcp_packets"] += 1
            tcp = packet[TCP]

            # Detectar SYN Flood (flag SYN sem ACK)
            if tcp.flags == "S":  # SYN only
                self.ip_syn[src_ip].append(now)
                self._check_syn_flood(src_ip, dst_ip, packet)

        elif packet.haslayer(UDP):
            self.stats["udp_packets"] += 1
            self.ip_udp[src_ip].append(now)

            # Detectar DNS Amplification
            if packet.haslayer(DNS):
                self.stats["dns_packets"] += 1
                dns_size = len(packet[DNS])
                self.ip_dns_responses[src_ip].append((now, dns_size))
                self._check_dns_amplification(src_ip, dst_ip, dns_size, packet)

            # Detectar UDP Flood geral
            self._check_udp_flood(src_ip, dst_ip, packet)

        elif packet.haslayer(ICMP):
            self.stats["icmp_packets"] += 1
            self.ip_icmp[src_ip].append(now)
            self._check_icmp_flood(src_ip, dst_ip, packet)

        # Verificar rate geral
        self._check_rate(src_ip, dst_ip, packet)

        # Limpeza periódica (a cada 1000 pacotes)
        if self.stats["total_packets"] % 1000 == 0:
            self._cleanup_old_data(now)

    def _check_syn_flood(self, src_ip: str, dst_ip: str, packet):
        """Detecta SYN Flood: muitos pacotes SYN sem ACK."""
        now = time.time()
        window = [t for t in self.ip_syn[src_ip] if now - t < 10]
        self.ip_syn[src_ip] = window

        syn_rate = len(window) / 10  # SYN por segundo

        if syn_rate > self.threshold_syn:
            self._raise_alert(
                src_ip=src_ip,
                dst_ip=dst_ip,
                attack_type="SYN Flood",
                severity="critical" if syn_rate > self.threshold_syn * 3 else "high",
                rate=syn_rate,
                packet=packet,
                details=f"{syn_rate:.0f} SYN/s para {dst_ip}:{packet[TCP].dport}",
            )

    def _check_udp_flood(self, src_ip: str, dst_ip: str, packet):
        """Detecta UDP Flood: volume anormal de pacotes UDP."""
        now = time.time()
        window = [t for t in self.ip_udp[src_ip] if now - t < 10]
        self.ip_udp[src_ip] = window

        udp_rate = len(window) / 10

        if udp_rate > self.threshold_pps:
            self._raise_alert(
                src_ip=src_ip,
                dst_ip=dst_ip,
                attack_type="UDP Flood",
                severity="high" if udp_rate > self.threshold_pps * 2 else "medium",
                rate=udp_rate,
                packet=packet,
                details=f"{udp_rate:.0f} UDP/s para {dst_ip}:{packet[UDP].dport}",
            )

    def _check_icmp_flood(self, src_ip: str, dst_ip: str, packet):
        """Detecta ICMP Flood: muitos pings de um mesmo IP."""
        now = time.time()
        window = [t for t in self.ip_icmp[src_ip] if now - t < 10]
        self.ip_icmp[src_ip] = window

        icmp_rate = len(window) / 10

        if icmp_rate > self.threshold_pps * 0.5:
            self._raise_alert(
                src_ip=src_ip,
                dst_ip=dst_ip,
                attack_type="ICMP Flood",
                severity="medium",
                rate=icmp_rate,
                packet=packet,
                details=f"{icmp_rate:.0f} ICMP/s de {src_ip}",
            )

    def _check_dns_amplification(self, src_ip: str, dst_ip: str, dns_size: int, packet):
        """Detecta DNS Amplification: respostas DNS grandes e frequentes."""
        now = time.time()
        recent = [(t, s) for t, s in self.ip_dns_responses[src_ip] if now - t < 10]
        self.ip_dns_responses[src_ip] = recent

        if len(recent) > 20:
            avg_size = sum(s for _, s in recent) / len(recent)
            if avg_size > 512:  # Respostas maiores que query normal
                self._raise_alert(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    attack_type="DNS Amplification",
                    severity="critical",
                    rate=len(recent) / 10,
                    packet=packet,
                    details=f"DNS responses avg {avg_size:.0f} bytes, {len(recent)} em 10s",
                )

    def _check_rate(self, src_ip: str, dst_ip: str, packet):
        """Verifica taxa geral de pacotes por IP."""
        now = time.time()
        window = [t for t in self.ip_packets[src_ip] if now - t < 10]
        self.ip_packets[src_ip] = window

        rate = len(window) / 10

        if rate > self.threshold_pps * 5:
            self._raise_alert(
                src_ip=src_ip,
                dst_ip=dst_ip,
                attack_type="High Rate Traffic",
                severity="high",
                rate=rate,
                packet=packet,
                details=f"{rate:.0f} pacotes/s total de {src_ip}",
            )

    def _raise_alert(self, src_ip, dst_ip, attack_type, severity, rate, packet, details):
        """Emite um alerta de ataque detectado."""
        now = datetime.utcnow()
        alert_key = f"{src_ip}:{attack_type}"

        # Cooldown para não spammar alertas do mesmo IP/tipo
        if alert_key in self.active_alerts:
            if (now - self.active_alerts[alert_key]).seconds < self.alert_cooldown:
                return

        self.active_alerts[alert_key] = now
        self.stats["alerts"] += 1

        # Salvar pacote suspeito
        self.suspicious_packets.append(packet)
        if len(self.suspicious_packets) >= 100:
            self._save_pcap()

        # Log colorido
        colors = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[33m", "low": "\033[32m"}
        reset = "\033[0m"
        color = colors.get(severity, "")

        logger.warning(
            f"{color}[ALERTA {severity.upper()}]{reset} {attack_type}\n"
            f"  Origem:  {src_ip}\n"
            f"  Destino: {dst_ip}\n"
            f"  Taxa:    {rate:.0f} pkt/s\n"
            f"  Detalhe: {details}"
        )

        # Enviar para o Attack Map (assíncrono)
        try:
            import aiohttp
            asyncio.get_event_loop().create_task(
                self._send_alert(src_ip, dst_ip, attack_type, severity, rate)
            )
        except RuntimeError:
            pass  # Sem event loop (modo síncrono)

    async def _send_alert(self, src_ip, dst_ip, attack_type, severity, rate):
        """Envia alerta para o Attack Map via API."""
        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                await session.post(
                    f"{self.api_url}/api/attacks/report",
                    json={
                        "source_ip": src_ip,
                        "target_ip": dst_ip,
                        "attack_type": attack_type,
                        "port": 0,
                        "protocol": "mixed",
                        "bandwidth_gbps": rate * 0.001,
                        "severity_override": severity,
                        "sniffer_data": {
                            "packets_per_second": rate,
                            "detection_method": "packet_analysis",
                        }
                    },
                    timeout=aiohttp.ClientTimeout(total=5)
                )
        except Exception:
            pass

    def _save_pcap(self):
        """Salva pacotes suspeitos em arquivo PCAP."""
        if not self.suspicious_packets:
            return

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(self.pcap_dir, f"suspicious_{timestamp}.pcap")

        try:
            wrpcap(filepath, self.suspicious_packets)
            logger.info(f"PCAP salvo: {filepath} ({len(self.suspicious_packets)} pacotes)")
            self.suspicious_packets = []
        except Exception as e:
            logger.error(f"Erro ao salvar PCAP: {e}")

    def _cleanup_old_data(self, now: float):
        """Remove dados antigos dos contadores."""
        cutoff = now - 30  # Mantém apenas 30 segundos
        for ip_dict in [self.ip_packets, self.ip_syn, self.ip_udp, self.ip_icmp]:
            for ip in list(ip_dict.keys()):
                ip_dict[ip] = [t for t in ip_dict[ip] if t > cutoff]
                if not ip_dict[ip]:
                    del ip_dict[ip]

    def _signal_handler(self, signum, frame):
        """Handler para Ctrl+C."""
        logger.info("\nParando captura...")
        self.running = False
        self._save_pcap()

    def _print_summary(self):
        """Imprime resumo da captura."""
        duration = (datetime.utcnow() - self.stats["start_time"]).total_seconds()

        print("\n" + "=" * 60)
        print("  RESUMO DA CAPTURA")
        print("=" * 60)
        print(f"  Duração:         {duration:.0f} segundos")
        print(f"  Total pacotes:   {self.stats['total_packets']:,}")
        print(f"  Taxa média:      {self.stats['total_packets']/max(duration,1):.0f} pkt/s")
        print(f"  TCP:             {self.stats['tcp_packets']:,}")
        print(f"  UDP:             {self.stats['udp_packets']:,}")
        print(f"  ICMP:            {self.stats['icmp_packets']:,}")
        print(f"  DNS:             {self.stats['dns_packets']:,}")
        print(f"  IPs únicos:      {len(self.stats['unique_sources']):,}")
        print(f"  Alertas:         {self.stats['alerts']}")
        print(f"  PCAPs salvos:    {self.pcap_dir}/")
        print("=" * 60)


# ─── Main ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Packet Sniffer com Detecção de DDoS",
        epilog="ATENÇÃO: Execute APENAS na sua própria rede!"
    )
    parser.add_argument(
        "--interface", "-i",
        default=None,
        help="Interface de rede (ex: eth0, wlan0). Default: todas"
    )
    parser.add_argument(
        "--api", "-a",
        default="http://localhost:8000",
        help="URL do backend do Attack Map"
    )
    parser.add_argument(
        "--threshold-pps",
        type=int, default=100,
        help="Threshold de pacotes/segundo para alerta (default: 100)"
    )
    parser.add_argument(
        "--threshold-syn",
        type=int, default=50,
        help="Threshold de SYN/segundo para alerta (default: 50)"
    )
    parser.add_argument(
        "--pcap-dir",
        default="captures",
        help="Diretório para salvar PCAPs (default: captures/)"
    )

    args = parser.parse_args()

    sniffer = PacketSniffer(
        interface=args.interface,
        api_url=args.api,
        threshold_pps=args.threshold_pps,
        threshold_syn=args.threshold_syn,
        pcap_dir=args.pcap_dir,
    )
    sniffer.start()


if __name__ == "__main__":
    main()
