
# device_sim.py — simula N devices legítimos
import requests, time, threading
from utils import sign_message

GATEWAY = 'http://127.0.0.1:5000/ingest'
LEDGER = 'http://127.0.0.1:5001'

N = 10 # nº de devices
INTERVAL = 1.0  # 1 req/s por device

def register_device(dev_id, key):
    """Registra o device no ledger para ser aceito pelo gateway."""
    try:
        requests.post(f'{LEDGER}/register_device', json={'id': dev_id, 'key': key}, timeout=2)
    except Exception as e:
        print(f"Erro ao registrar {dev_id}: {e}")

def device_worker(dev_id, key):
    while True:
        ts = time.time()
        payload = {'sensor':'temp','value': (20 + (abs(hash(dev_id)) % 10))}
        message = f"{dev_id}|{ts}|{payload}"
        sig = sign_message(key, message)
        body = {'device_id': dev_id, 'ts': ts, 'payload': payload, 'sig': sig}
        try:
            send = time.time()
            r = requests.post(GATEWAY, json=body, timeout=3)
            try:
                resp = r.json()
            except:
                resp = r.text
            rtt = time.time() - send
            print(f"[{dev_id}] {r.status_code} RTT={rtt:.3f}s {resp}")
        except Exception as e:
            print(f"[{dev_id}] erro: {e}")
        time.sleep(INTERVAL)

if __name__ == '__main__':
    threads = []
    for i in range(N):
        dev_id = f"dev-{i}"
        key = f"key-{i}"
        register_device(dev_id, key)
        t = threading.Thread(target=device_worker, args=(dev_id, key), daemon=True)
        t.start()
        threads.append(t)
    while True:
        time.sleep(10)
