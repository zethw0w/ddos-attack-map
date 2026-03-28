# Live DDoS Attack Map — Projeto Final de Cibersegurança

Visualização em tempo real de ataques DDoS com pipeline de Threat Intelligence, ML, Honeypot e Packet Sniffer.

## Arquitetura

```
Frontend (React+Three.js) ←WebSocket→ FastAPI Backend
                                         │
                    ┌────────┬────────┬───┴────┬──────────┐
                    │AbuseIPDB│Cloudflare│GeoLite2│ML Model │
                    │[REF 1,2]│[REF 3]  │[REF 1] │[REF 8]  │
                    └────────┴────────┴────────┴──────────┘
                                    ▲
                        ┌───────────┤
                    Honeypot    Packet Sniffer
                    [REF 4-7]    [REF 3,10]
```

## Setup Rápido

```bash
git clone https://github.com/seu-usuario/ddos-attack-map.git
cd ddos-attack-map
python3 -m venv venv && source venv/bin/activate
pip install fastapi uvicorn websockets aiohttp python-dotenv
cp .env.example .env
cd backend && uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

## Setup Completo

### API Keys (gratuitas)
- AbuseIPDB: https://www.abuseipdb.com/register (1000/dia)
- MaxMind GeoLite2: https://www.maxmind.com/en/geolite2/signup
- Cloudflare Radar: https://developers.cloudflare.com (público)

### Instalar tudo
```bash
pip install -r requirements.txt
```

### Treinar ML
```bash
cd backend && python -c "from threat_classifier import train_model; train_model()"
```

### Honeypot (VM separada)
```bash
git clone https://github.com/cowrie/cowrie.git && cd cowrie
python3 -m venv cowrie-env && source cowrie-env/bin/activate
pip install -r requirements.txt
cp etc/cowrie.cfg.dist etc/cowrie.cfg
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
bin/cowrie start
# Integrar: python honeypot/honeypot_feed.py --test --api http://localhost:8000
```

### Packet Sniffer (requer root)
```bash
sudo python sniffer/packet_sniffer.py --interface eth0 --api http://localhost:8000
```

### Frontend
```bash
npx create-react-app frontend && cd frontend && npm install three
# Copie frontend/ddos-attack-map.jsx para src/ e importe no App.js
```

## Módulos

| Arquivo | Função | Referências |
|---------|--------|-------------|
| backend/main.py | FastAPI + WebSocket + pipeline | REF 9, 13, 14 |
| backend/abuseipdb_client.py | Reputação de IPs | REF 1, 2 |
| backend/geolocation.py | IP → lat/lng | REF 1 |
| backend/cloudflare_radar.py | Dados DDoS + simulação | REF 3 |
| backend/threat_classifier.py | ML (GradientBoosting) + regras | REF 8 |
| honeypot/honeypot_feed.py | Monitor Cowrie em tempo real | REF 4, 5, 6, 7 |
| sniffer/packet_sniffer.py | Detecção DDoS com Scapy | REF 3, 10 |

## Referências (14 fontes)

### Medium
- **[REF 1]** @vishnurg — "Turning Raw IP Data into a Global Cyber Threat Map" [Link](https://medium.com/@vishnurg/turning-raw-ip-data-into-a-global-cyber-threat-map-with-python-830b119cc4b1)
- **[REF 2]** @onmouse0ver — "Automate Threat Analysis: AbuseIPDB" [Link](https://medium.com/@onmouse0ver/part-four-a-practical-guide-to-automate-threat-analysis-abuse-ipdb-combining-the-scripts-1a1b3b03b222)
- **[REF 4]** @aakrsht — "Implementing Cowrie Honeypot System" [Link](https://aakrsht.medium.com/implementing-and-analysing-cowrie-honeypot-system-fbaa0c1798ff)
- **[REF 5]** @ayodeledavid123 — "SSH Honeypot with Cowrie & Splunk" [Link](https://medium.com/@ayodeledavid123/building-an-ssh-honeypot-tracking-attackers-with-cowrie-splunk-5998a8ce3f28)
- **[REF 6]** @pedrinazzim — "Cowrie Honeypot Log Analysis" [Link](https://medium.com/@pedrinazzim/weekend-plan-cowrie-honeypot-log-analysis-afd707f801f6)
- **[REF 8]** @nayangoel — "ML in Cybersecurity: Beyond the Hype" [Link](https://medium.com/@nayangoel/machine-learning-in-cybersecurity-beyond-the-hype-bbbce459d189)
- **[REF 10]** @genrunic — "DDoS Detection Using Python Scapy" [Link](https://medium.com/@genrunic/dos-ddos-detection-using-python-scapy-ea66ee59ac0f)
- **[REF 14]** @sagar9225 — "Threat Intelligence Aggregator with Python" [Link](https://medium.com/@sagar9225/building-a-threat-intelligence-aggregator-using-python-and-apis-to-collect-and-correlate-data-c1a0df0afbac)

### Substack
- **[REF 3]** @darkmarc — "DDoS Attack Detection Techniques" [Link](https://darkmarc.substack.com/p/ddos-attack-detection-techniques)
- **[REF 7]** @khenry — "T-Pot Honeypots on AWS" [Link](https://khenry.substack.com/p/threat-intelligence-and-analysis)
- **[REF 9]** @pythonandchill — "Protect Your API From Abuse" [Link](https://pythonandchill.substack.com/p/how-to-protect-your-api-from-abusive)
- **[REF 11]** @elwalikarkoub — "Anomaly Detection in Wazuh" [Link](https://elwalikarkoub.substack.com/p/elevate-security-with-anomaly-detection)
- **[REF 12]** @elwalikarkoub — "Discord & Wazuh Integration" [Link](https://elwalikarkoub.substack.com/p/discord-and-wazuh-integration)
- **[REF 13]** @pocketflow — "FastAPI & WebSockets" [Link](https://pocketflow.substack.com/p/build-an-llm-web-app-in-python-from-b33)

### Docs Oficiais
FastAPI | AbuseIPDB API | Cloudflare Radar API | MaxMind GeoLite2 | Cowrie | Wazuh | Three.js | Scapy | scikit-learn

Referências detalhadas em [docs/REFERENCES.md](docs/REFERENCES.md).

## Licença
MIT — Uso educacional. Nunca execute em redes de terceiros sem autorização.
