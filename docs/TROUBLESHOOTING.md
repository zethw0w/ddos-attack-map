# Guia de Resolução de Problemas — DDoS Attack Map

Este guia cobre os problemas mais comuns reportados ao configurar e operar o Live DDoS Attack Map.

---

## 1. Backend não inicia

### Sintoma
Ao executar `uvicorn main:app --port 8000` ou `python main.py`, o servidor não sobe e aparece um erro como:
```
ERROR:    [Errno 98] Address already in use
```
ou a porta 8000 não responde.

### Causa A — Porta 8000 já em uso por outro processo
Outro serviço (outra instância do backend, um servidor HTTP qualquer) está ocupando a porta.

### Solução
```bash
# Linux / macOS — descobrir qual processo usa a porta
lsof -i :8000
kill -9 <PID>

# Windows — descobrir qual processo usa a porta
netstat -ano | findstr :8000
taskkill /PID <PID> /F

# Alternativa: usar outra porta
uvicorn main:app --port 8001
```

---

### Causa B — Módulos Python não instalados
O backend depende de `fastapi`, `uvicorn`, `aiohttp`, `geoip2`, `scikit-learn`, entre outros.

### Solução
```bash
# A partir da raiz do projeto
pip install -r requirements.txt

# Se usar ambiente virtual (recomendado)
python -m venv backend/venv
source backend/venv/bin/activate    # Linux/macOS
backend\venv\Scripts\activate       # Windows
pip install -r requirements.txt
```

Se houver erro de compilação com `scikit-learn` no Windows, instale o Visual C++ Build Tools ou use:
```bash
pip install scikit-learn --prefer-binary
```

---

## 2. Frontend não conecta ao WebSocket

### Sintoma
O mapa carrega, mas o status mostra **CONNECTING** indefinidamente ou **OFFLINE**. Nenhum ataque aparece.  O console do navegador exibe erros como:
```
WebSocket connection to 'ws://localhost:8000/ws/attacks' failed
```

### Causa A — CORS bloqueando a origem do frontend
O backend aceita conexões apenas das origens listadas em `ALLOWED_ORIGINS`.

### Solução
No arquivo `.env` do backend (ou como variável de ambiente), configure:
```
ALLOWED_ORIGINS=http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173
```
Reinicie o backend após alterar.

---

### Causa B — Firewall bloqueando a porta 8000
O firewall do sistema operacional ou de rede pode bloquear conexões WebSocket na porta 8000.

### Solução
```bash
# Linux (ufw)
sudo ufw allow 8000/tcp

# Windows — abrir o Windows Defender Firewall e adicionar regra de entrada para porta 8000
```

---

### Causa C — URL do WebSocket incorreta no frontend
O frontend usa `VITE_WS_URL` ou detecta automaticamente o hostname.  Em ambientes com proxy reverso ou Docker, o hostname pode ser diferente.

### Solução
Crie (ou edite) `frontend/app/.env`:
```
VITE_WS_URL=ws://SEU_IP_OU_HOSTNAME:8000/ws/attacks
```
Então rebuilde o frontend:
```bash
cd frontend/app
npm run build
```

---

## 3. GeoLite2 não encontrado

### Sintoma
O backend inicia mas exibe no log:
```
ERROR: GeoLite2-City.mmdb not found
```
As coordenadas de todos os ataques aparecem como `0, 0` (Oceano Atlântico).

### Causa
O arquivo de banco de dados de geolocalização MaxMind GeoLite2 não está presente.

### Solução
1. Crie uma conta gratuita em [https://www.maxmind.com/en/geolite2/signup](https://www.maxmind.com/en/geolite2/signup)
2. Baixe o arquivo **GeoLite2-City.mmdb**
3. Coloque o arquivo em:
   ```
   backend/GeoLite2-City.mmdb
   ```
   ou configure o caminho correto em `geolocation.py`.
4. Reinicie o backend.

> **Nota:** O arquivo `.mmdb` é atualizado toda terça-feira pela MaxMind.  Para manter a precisão, configure um cron job para baixar automaticamente com a chave de licença fornecida pela MaxMind.

---

## 4. Modelos ML não carregam

### Sintoma
O log do backend mostra:
```
INFO: Nenhum modelo ML encontrado. Usando regras heurísticas.
```
O endpoint `/api/ml/info` retorna `"loaded": false` para todos os modelos.

### Causa
Os arquivos `.joblib` dos modelos treinados não existem na pasta `backend/models/`.

### Solução — Treinar o modelo IP Classifier (fallback)
```bash
cd backend
python threat_classifier.py   # executa train_model() automaticamente
```
Isso gera `backend/models/ip_classifier.joblib`.

### Solução — Treinar os modelos CIC-DDoS2019
```bash
cd backend
python train_cic_model.py
```
Arquivos gerados:
- `backend/models/ddos_binary_classifier.joblib` (acurácia ~99.65%)
- `backend/models/ddos_classifier_cic.joblib` (acurácia ~94.03%)
- `backend/models/binary_label_encoder.joblib`
- `backend/models/cic_label_encoder.joblib`
- `backend/models/cic_features.joblib`

> O dataset CIC-DDoS2019 deve ser baixado separadamente em [https://www.unb.ca/cic/datasets/ddos-2019.html](https://www.unb.ca/cic/datasets/ddos-2019.html) e extraído antes de executar o script de treinamento.

---

## 5. AbuseIPDB sem resposta

### Sintoma
Todos os ataques mostram `abuse_score` gerado por simulação (campo `"_simulated": true` na resposta).  O log exibe:
```
WARNING: ABUSEIPDB_API_KEY não configurada!
```
ou:
```
WARNING: AbuseIPDB: Rate limit atingido!
```

### Causa A — API key não configurada
A variável de ambiente `ABUSEIPDB_API_KEY` está vazia ou ausente.

### Solução
1. Registre-se gratuitamente em [https://www.abuseipdb.com/register](https://www.abuseipdb.com/register)
2. Acesse **Account > API** e copie sua chave
3. Crie o arquivo `backend/.env`:
   ```
   ABUSEIPDB_API_KEY=sua_chave_aqui
   ```
4. Reinicie o backend.

---

### Causa B — Rate limit de 1 000 requisições/dia atingido (plano gratuito)
O cliente implementa um limite interno de segurança de 950 requisições/dia.

### Solução
- Aguarde a meia-noite UTC (o contador é resetado automaticamente).
- Para aumentar o limite, faça upgrade para o plano pago na AbuseIPDB.
- O cache de 1 hora por IP reduz o consumo significativamente; verificar `GET /api/stats` para ver `daily_requests` atual.

---

### Causa C — API key inválida
A chave foi revogada, expirou ou foi digitada incorretamente.

### Solução
Verifique manualmente:
```bash
curl -G https://api.abuseipdb.com/api/v2/check \
  --data-urlencode "ipAddress=8.8.8.8" \
  -H "Key: SUA_CHAVE" \
  -H "Accept: application/json"
```
Se o retorno for HTTP 401, a chave é inválida.  Gere uma nova chave no painel da AbuseIPDB.

---

## 6. Sniffer sem captura de pacotes

### Sintoma
O script `sniffer/packet_sniffer.py` roda sem erros mas não detecta nem envia nenhum ataque.

### Causa A — Permissões insuficientes (root necessário)
O Scapy precisa de acesso raw socket, que requer privilégios de administrador.

### Solução
```bash
# Linux / macOS
sudo python sniffer/packet_sniffer.py

# Alternativa: conceder capabilities ao Python
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

---

### Causa B — Scapy não instalado
O sniffer depende da biblioteca `scapy`.

### Solução
```bash
pip install scapy
```

---

### Causa C — Interface de rede incorreta
O sniffer pode estar escutando em uma interface que não recebe tráfego.

### Solução
Edite `sniffer/packet_sniffer.py` e defina a interface correta:
```python
sniff(iface="eth0", ...)   # Linux
sniff(iface="Wi-Fi", ...)  # Windows
```
Para listar interfaces disponíveis:
```python
from scapy.all import get_if_list
print(get_if_list())
```

---

## 7. Honeypot não envia eventos

### Sintoma
O Cowrie honeypot está rodando mas nenhum evento de SSH Brute Force aparece no mapa.

### Causa A — Caminho do `cowrie.json` incorreto
O script `honeypot/honeypot_feed.py` lê o arquivo de log do Cowrie.  Se o caminho estiver errado, nenhum evento é lido.

### Solução
Edite `honeypot/honeypot_feed.py` e ajuste o caminho:
```python
COWRIE_LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
```
Verifique o caminho real no seu servidor:
```bash
find / -name "cowrie.json" 2>/dev/null
```

---

### Causa B — Backend offline ou URL incorreta
O feed tenta postar para `http://localhost:8000/api/attacks/report`, mas o backend não está rodando ou está em outra porta/host.

### Solução
1. Confirme que o backend está ativo: `curl http://localhost:8000/api/stats`
2. Edite a URL no script `honeypot/honeypot_feed.py`:
   ```python
   BACKEND_URL = "http://SEU_HOST:8000/api/attacks/report"
   ```

---

## 8. Docker — container não sobe

### Sintoma
`docker compose up` falha com erros como:
```
Error starting userland proxy: listen tcp 0.0.0.0:8000: bind: address already in use
```
ou o container sobe mas nenhuma porta responde.

### Causa A — Porta já em uso no host
Outro processo (ou instância anterior do Docker) ocupa a porta 8000 ou 5173.

### Solução
```bash
# Verificar quem usa a porta
lsof -i :8000   # ou netstat no Windows

# Parar containers antigos
docker compose down

# Usar portas alternativas editando docker-compose.yml
ports:
  - "8001:8000"   # host:container
```

---

### Causa B — Imagem desatualizada ou build corrompido
O Docker pode estar usando uma imagem cacheada de uma versão antiga.

### Solução
```bash
docker compose down --volumes
docker compose build --no-cache
docker compose up
```

---

### Causa C — GeoLite2 ou modelos ausentes no build
O `Dockerfile.backend` pode não copiar os arquivos necessários se eles não existirem antes do build.

### Solução
1. Certifique-se de que `backend/GeoLite2-City.mmdb` existe antes de buildar.
2. Treine os modelos ML antes do build: `python backend/threat_classifier.py`
3. Rebuilde: `docker compose build --no-cache backend`

---

## 9. Windows — erros específicos

### Sintoma A — `geteuid` AttributeError
```
AttributeError: module 'os' has no attribute 'geteuid'
```

### Causa
Código que chama `os.geteuid()` não existe no Windows (é uma função POSIX).

### Solução
Este erro já foi corrigido no código — `geteuid` é chamado apenas em sistemas não-Windows com `platform.system() != 'Windows'`.  Se o erro ainda aparece, verifique se está usando a versão mais recente do código.  Caso precise corrigir manualmente:
```python
import platform
if platform.system() != 'Windows':
    if os.geteuid() != 0:
        print("Aviso: execute como root para captura de pacotes")
```

---

### Sintoma B — Scapy não captura pacotes no Windows
```
OSError: [WinError 10013] An attempt was made to access a socket in a way
forbidden by its access permissions
```

### Causa
O Scapy no Windows requer o **Npcap** (substituto do WinPcap) para captura de pacotes em modo raw.

### Solução
1. Baixe o Npcap em [https://npcap.com/#download](https://npcap.com/#download)
2. Instale marcando a opção **"Install Npcap in WinPcap API-compatible Mode"**
3. Reinicie o terminal (ou o sistema, se necessário)
4. Execute o sniffer **como Administrador**:
   ```
   Botão direito no terminal → "Executar como administrador"
   python sniffer/packet_sniffer.py
   ```

---

### Sintoma C — `npm run dev` não encontra o Vite
```
'vite' is not recognized as an internal or external command
```

### Causa
As dependências do Node.js não foram instaladas ou o `node_modules` está corrompido.

### Solução
```cmd
cd frontend\app
npm install
npm run dev
```
Se o problema persistir, delete `node_modules` e `package-lock.json` e reinstale:
```cmd
rmdir /s /q node_modules
del package-lock.json
npm install
```
