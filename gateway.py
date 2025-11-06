
# gateway.py - validação, rate limiting e integração com ledger (v2 comentado)
# Função: atuar como "API Gateway" para dispositivos IoT.
# Pipeline de cada requisição /ingest:
# 1) Valida ID e assinatura HMAC (autenticação leve) consultando o ledger (cacheado).
# 2) Aplica período de graça (GRACE_SECONDS) no primeiro contato de cada device.
# 3) Aplica rate-limiting por Token Bucket (por device) -> 429 em excesso.
# 4) Escalona para bloqueio temporário após RL hits repetidos -> 403.
# 5) Encaminha payload válido ao backend e registra incidentes no ledger quando necessário.


# gateway.py - validation, rate limiting, ledger integration (v2)
from flask import Flask, request, jsonify
import requests, time, threading, hmac
from utils import sign_message, TokenBucket

# URLs dos serviços locais
LEDGER_URL = 'http://127.0.0.1:5001'
SERVER_URL = 'http://127.0.0.1:5002/data'

app = Flask(__name__)

# Caches e estados (memória do processo do gateway)
device_cache = {}      # cache de registros do ledger (id -> {found,key,authorized})
cache_lock = threading.Lock()
rate_limiters = {}  # device_id -> TokenBucket

# Parâmetros principais de mitigação (v2)
DEFAULT_RATE = 2.0        # tokens/s (taxa sustentada por device)
DEFAULT_CAPACITY = 4.0    # estouro tolerado (burst) por device
SUSPICIOUS_THRESHOLD = 3  # falhas de HMAC antes de marcar como "suspect"
RL_ESCALATE = 10          # Nº de 429 consecutivos p/ escalar a "malicious"
BLOCK_DURATION = 120      # (s) tempo de bloqueio após escalonamento
COOL_DOWN = 30            # (s) sem 429 -> zera contador rl_hits
GRACE_SECONDS = 15        # (s) período inicial sem rate-limit no primeiro contato do device

# Estado por device (failures de HMAC, flags, bloqueios, etc.)
device_flags = {}   # dev_id -> {fails,status,blocked_until,rl_hits,last_rl,first_seen}

def get_device_from_ledger(dev_id):

    """Consulta o ledger pelo registro do device, com cache em memória.
Evita consultas repetidas ao ledger sob alta carga."""
    with cache_lock:
        if dev_id in device_cache:
            return device_cache[dev_id]
    try:
        r = requests.get(f'{LEDGER_URL}/get_device/{dev_id}', timeout=1)
        if r.status_code==200:
            obj = r.json()
            with cache_lock:
                device_cache[dev_id] = obj
            return obj
    except Exception:
        # Falha de comunicação com ledger -> tratar como None (fail‑open vs fail‑closed)
        # Aqui optamos por fail-closed (negação) ao checar abaixo.
        return None
    return None

def record_incident(dev_id, data):
    """Escreve uma entrada de incidente no ledger (cadeia de hash simples).
      Não bloqueia o caminho (timeout curto)."""
    try:
        requests.post(f'{LEDGER_URL}/record_incident', json={'device_id':dev_id,'data':data}, timeout=2)
    except:
        pass

def hmac_compare(a,b):
    """Comparação segura para assinaturas HMAC."""
    try:
        return hmac.compare_digest(a,b)
    except:
        return a==b

def is_blocked(dev_id):
    st = device_flags.get(dev_id, {})
    until = st.get('blocked_until', 0)
    return time.time() < until and st.get('status') == 'malicious'

@app.route('/ingest', methods=['POST'])
def ingest():
    """Endpoint principal chamado pelos devices.
     Entrada esperada: {device_id, ts, payload, sig}
     Saídas: 200 (encaminhado), 429 (rate limit), 403 (bloqueado/assinatura inválida), 400/502 em erros."""
    req = request.json or {}
    dev_id = req.get('device_id')
    signature = req.get('sig','')
    payload = req.get('payload', {})
    ts = req.get('ts',0)
    if not dev_id or not signature:
        return jsonify({'status':'bad_request'}), 400

    now = time.time()
    st = device_flags.setdefault(dev_id, {'fails':0,'status':'ok','blocked_until':0,'rl_hits':0,'last_rl':0,'first_seen': now})
    if 'first_seen' not in st:
        st['first_seen'] = now

    if is_blocked(dev_id):
        record_incident(dev_id, {'reason':'blocked_drop'})
        print(f"[GATEWAY] DROP (blocked) dev={dev_id}")
        return jsonify({'status':'blocked'}), 403
    
    # 2) Autorização + HMAC (ledger)
    dev = get_device_from_ledger(dev_id)
    if not dev or not dev.get('found',False) or not dev.get('authorized',False):
        record_incident(dev_id, {'reason':'unknown_or_unauthorized'})
        print(f"[GATEWAY] REJECT unknown dev={dev_id}")
        return jsonify({'status':'unauthorized'}), 403

    key = dev['key']
    message = f"{dev_id}|{ts}|{payload}"
    expected = sign_message(key, message)
    if not hmac_compare(expected, signature):
        st['fails'] += 1
        if st['fails'] >= SUSPICIOUS_THRESHOLD:
            st['status'] = 'suspect'
            record_incident(dev_id, {'reason':'signature_failures','count':st['fails']})
            print(f"[GATEWAY] SUSPECT (sig) dev={dev_id} fails={st['fails']}")
        return jsonify({'status':'bad_signature'}), 403

    # Sucesso de HMAC: cooldown dos hits de rate limit após inatividade
    if st['last_rl'] and (now - st['last_rl'] > COOL_DOWN):
        st['rl_hits'] = 0
    st['fails'] = 0
    if st['status'] != 'malicious':
        st['status'] = 'ok'

    # 3) Período de graça no primeiro contato -> evita falso positivo de arranque
    if (now - st['first_seen']) < GRACE_SECONDS:
        print(f"[GATEWAY] GRACE dev={dev_id} -> forward")
        try:
            r = requests.post(SERVER_URL, json=payload, timeout=2)
            return jsonify({'status':'forwarded','backend_status': r.json()}), r.status_code
        except Exception as e:
            record_incident(dev_id, {'reason':'backend_down','error':str(e)})
            return jsonify({'status':'backend_error'}), 502

    # 4) Rate limiting por token bucket (por device)
    if dev_id not in rate_limiters:
        rate_limiters[dev_id] = TokenBucket(rate_per_sec=DEFAULT_RATE, capacity=DEFAULT_CAPACITY)

    if not rate_limiters[dev_id].consume(1.0):
        st['rl_hits'] += 1
        st['last_rl'] = now
        st['status'] = 'suspect'
        record_incident(dev_id, {'reason':'rate_limit_exceeded','rl_hits':st['rl_hits']})
        print(f"[GATEWAY] RLIMIT dev={dev_id} hits={st['rl_hits']}")
        if st['rl_hits'] >= RL_ESCALATE:
            st['status'] = 'malicious'
            st['blocked_until'] = now + BLOCK_DURATION
            record_incident(dev_id, {'reason':'escalated_block','blocked_seconds':BLOCK_DURATION})
            print(f"[GATEWAY] BLOCK dev={dev_id} for {BLOCK_DURATION}s")
        return jsonify({'status':'rate_limited'}), 429

    # 5) Encaminhamento ao backend
    try:
        print(f"[GATEWAY] OK dev={dev_id} -> forward")
        r = requests.post(SERVER_URL, json=payload, timeout=2)
        return jsonify({'status':'forwarded','backend_status': r.json()}), r.status_code
    except Exception as e:
        record_incident(dev_id, {'reason':'backend_down','error':str(e)})
        return jsonify({'status':'backend_error'}), 502


"""Retorna snapshot do estado interno por device (para inspeção/diagnóstico)."""
@app.route('/status')
def status():
    return jsonify({'devices': device_flags})

@app.route('/admin/reset', methods=['POST'])
def admin_reset():
    """Limpa estado em memória (flags e buckets) — útil para repetir experimentos."""
    device_flags.clear()
    rate_limiters.clear()
    return jsonify({'status':'reset_ok'})

@app.route('/admin/unblock/<dev_id>', methods=['POST'])
def admin_unblock(dev_id):
    """Desbloqueia manualmente um device e zera contadores (para demonstrações)."""
    st = device_flags.get(dev_id)
    if st:
        st['status'] = 'ok'
        st['blocked_until'] = 0
        st['rl_hits'] = 0
        st['fails'] = 0
    rate_limiters.pop(dev_id, None)
    return jsonify({'status':'unblocked', 'dev': dev_id})

if __name__ == '__main__':
    app.run(port=5000)
