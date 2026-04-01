# Guia de Deploy — Live DDoS Attack Map

## Desenvolvimento Local (sem Docker)

### Pré-requisitos
- Python 3.11+
- Node.js 20+
- GeoLite2-City.mmdb (veja seção abaixo)

### Backend

```bash
# Na raiz do projeto
pip install -r requirements.txt

# Copie e edite as variáveis de ambiente
cp .env.example .env   # ou crie o .env manualmente

# Inicie o servidor FastAPI
cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

O backend ficará disponível em `http://localhost:8000`.  
Documentação interativa (Swagger): `http://localhost:8000/docs`.

### Frontend

```bash
# Em outro terminal
cd frontend/app
npm install
npm run dev
```

O frontend ficará disponível em `http://localhost:5173`.

---

## Com Docker

### Pré-requisitos
- Docker 24+ e Docker Compose v2
- Arquivo `.env` configurado na raiz do projeto

### Subir tudo com um comando

```bash
# Na raiz do projeto
docker compose up --build
```

- Frontend: `http://localhost`
- Backend API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

### Comandos úteis

```bash
# Rodar em background
docker compose up --build -d

# Ver logs
docker compose logs -f

# Parar
docker compose down

# Parar e remover volumes
docker compose down -v
```

---

## Variáveis de Ambiente Necessárias

Crie um arquivo `.env` na raiz do projeto com:

```env
# ── Segurança ────────────────────────────────────────────────────────────
# Chave secreta para proteção de endpoints (use uma string longa e aleatória)
API_SECRET_KEY=troque-por-uma-chave-segura

# Origens permitidas pelo CORS (separe múltiplas por vírgula)
# Em produção, use apenas o domínio real — nunca deixe *
ALLOWED_ORIGINS=http://localhost:5173,http://localhost:3000

# ── Integrações externas (opcionais) ─────────────────────────────────────
ABUSEIPDB_API_KEY=sua_chave_aqui
CLOUDFLARE_API_TOKEN=sua_chave_aqui
```

> Nunca comite o arquivo `.env` no repositório. Ele já está no `.gitignore`.

---

## Como Obter o GeoLite2-City.mmdb

O arquivo de geolocalização é fornecido gratuitamente pela MaxMind mediante cadastro:

1. Acesse [https://www.maxmind.com/en/geolite2/signup](https://www.maxmind.com/en/geolite2/signup) e crie uma conta gratuita.
2. Após login, vá em **Download Databases** e baixe o **GeoLite2 City** no formato **mmdb**.
3. Coloque o arquivo em:
   ```
   data/GeoLite2-City.mmdb
   ```
4. O backend monta este diretório automaticamente (via volume Docker ou caminho local).

---

## Como Treinar o Modelo ML (CIC-DDoS2019)

O modelo de classificação de ataques usa o dataset CIC-DDoS2019. Para retreinar:

```bash
# Na raiz do projeto (com as dependências instaladas)
python backend/train_cic_model.py
```

O script salva os artefatos treinados em `models/`. Esses arquivos são montados no container via volume (`./models:/app/models`), portanto não é necessário reconstruir a imagem após o treinamento.

---

## Produção

Antes de expor em produção, garanta:

- **HTTPS**: coloque um reverse proxy (Cloudflare, Caddy, Certbot+Nginx) na frente.
- **CORS**: defina `ALLOWED_ORIGINS` com o domínio real, sem curingas.
- **API_SECRET_KEY**: use uma chave forte gerada com `openssl rand -hex 32`.
- **Firewall**: exponha apenas as portas 80 e 443. A porta 8000 não precisa ser pública.
- **Atualizações do GeoLite2**: o banco de IPs é atualizado mensalmente — automatize o download via cron ou MaxMind GeoIP Update.
