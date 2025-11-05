# gateway.py - validation, rate limiting, ledger integration (v2)
from flask import Flask, request, jsonify
import requests, time, threading, hmac
from utils import sign_message, TokenBucket

LEDGER_URL = 'http://127.0.0.1:5001'
SERVER_URL = 'http://127.0.0.1:5002/data'

app = Flask(__name__)

# Cache e estruturas
device_cache = {}
cache_lock = threading.Lock()
rate_limiters = {}  # device_id -> TokenBucket

# Parâmetros (ajustados)
DEFAULT_RATE = 2.0        # tokens/s
DEFAULT_CAPACITY = 4.0    # burst tolerado
SUSPICIOUS_THRESHOLD = 3  # falhas de assinatura p/ "suspect"
RL_ESCALATE = 10          # nº de rate-limits p/ virar "malicious"
BLOCK_DURATION = 120      # segundos
COOL_DOWN = 30            # s sem violação zera rl_hits
GRACE_SECONDS = 15        # período de graça após first_seen

device_flags = {}   # dev_id -> dict

def get_device_from_ledger(dev_id):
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
        return None
    return None

def record_incident(dev_id, data):
    try:
        requests.post(f'{LEDGER_URL}/record_incident', json={'device_id':dev_id,'data':data}, timeout=2)
    except:
        pass

def hmac_compare(a,b):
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

    # sucesso de assinatura: cooldown
    if st['last_rl'] and (now - st['last_rl'] > COOL_DOWN):
        st['rl_hits'] = 0
    st['fails'] = 0
    if st['status'] != 'malicious':
        st['status'] = 'ok'

    # período de graça
    if (now - st['first_seen']) < GRACE_SECONDS:
        print(f"[GATEWAY] GRACE dev={dev_id} -> forward")
        try:
            r = requests.post(SERVER_URL, json=payload, timeout=2)
            return jsonify({'status':'forwarded','backend_status': r.json()}), r.status_code
        except Exception as e:
            record_incident(dev_id, {'reason':'backend_down','error':str(e)})
            return jsonify({'status':'backend_error'}), 502

    # rate-limiter per device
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

    # encaminhar para backend
    try:
        print(f"[GATEWAY] OK dev={dev_id} -> forward")
        r = requests.post(SERVER_URL, json=payload, timeout=2)
        return jsonify({'status':'forwarded','backend_status': r.json()}), r.status_code
    except Exception as e:
        record_incident(dev_id, {'reason':'backend_down','error':str(e)})
        return jsonify({'status':'backend_error'}), 502

@app.route('/status')
def status():
    return jsonify({'devices': device_flags})

@app.route('/admin/reset', methods=['POST'])
def admin_reset():
    device_flags.clear()
    rate_limiters.clear()
    return jsonify({'status':'reset_ok'})

@app.route('/admin/unblock/<dev_id>', methods=['POST'])
def admin_unblock(dev_id):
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
