# attack_sim.py - burst genérico (lab)
import requests, time, threading
from utils import sign_message

GATEWAY = 'http://127.0.0.1:5000/ingest'
LEDGER = 'http://127.0.0.1:5001'

ATTACKERS = 5
BURST_RATE = 0.005   # mais intenso
BURST_DURATION = 25  # mais longo

def attack_worker(dev_id, key):
    end = time.time() + BURST_DURATION
    while time.time() < end:
        ts = time.time()
        payload = {'sensor':'temp','value': 9999, 'attack': True}
        message = f"{dev_id}|{ts}|{payload}"
        sig = sign_message(key, message)
        body = {'device_id': dev_id, 'ts': ts, 'payload': payload, 'sig': sig}
        try:
            r = requests.post(GATEWAY, json=body, timeout=1)
            print(f"[ATTACK {dev_id}] {r.status_code} {r.text}")
        except Exception as e:
            print("err", e)
        time.sleep(BURST_RATE)

if __name__ == '__main__':
    for i in range(ATTACKERS):
        dev_id = f"dev-{i}"     # simula comprometidos reais
        key = f"key-{i}"
        t = threading.Thread(target=attack_worker, args=(dev_id, key), daemon=True)
        t.start()
    while True:
        time.sleep(1)
