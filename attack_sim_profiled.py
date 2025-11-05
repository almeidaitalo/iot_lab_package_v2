# attack_sim_profiled.py - ataca IDs fixos para forçar escalonamento/403
import requests, time, threading
from utils import sign_message

GATEWAY = 'http://127.0.0.1:5000/ingest'
LEDGER = 'http://127.0.0.1:5001'

TARGET_IDS = ["dev-0", "dev-1", "dev-2"]  # mesmos IDs, acumulam rl_hits
BURST_RATE = 0.003
BURST_DURATION = 30

def worker(dev_id, key):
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
    for dev_id in TARGET_IDS:
        key = f"key-{dev_id.split('-')[-1]}"
        threading.Thread(target=worker, args=(dev_id, key), daemon=True).start()
    while True:
        time.sleep(1)
