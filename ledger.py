# ledger.py — ledger baseado em SQLite + Flask
# Tabelas:
# - devices(id, key, authorized)
# - incidents(id, device_id, ts, data, prev_hash, hash)
# Encadeia hash (prev_hash -> hash) para imutabilidade simples (prova de integridade).

from flask import Flask, request, jsonify
import sqlite3, time, hashlib, json

DB = 'ledger.db'
app = Flask(__name__)

def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, key TEXT, authorized INTEGER)''')
    c.execute('''CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, ts REAL, data TEXT, prev_hash TEXT, hash TEXT)''')
    conn.commit()
    conn.close()

def last_hash():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT hash FROM incidents ORDER BY id DESC LIMIT 1')
    row = c.fetchone()
    conn.close()
    return row[0] if row else ''

@app.route('/register_device', methods=['POST'])
def register_device():
    payload = request.json
    dev_id = payload['id']
    key = payload['key']
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('INSERT OR REPLACE INTO devices (id,key,authorized) VALUES (?,?,1)', (dev_id, key))
    conn.commit()
    conn.close()
    return jsonify({'status':'ok'})

@app.route('/get_device/<dev_id>')
def get_device(dev_id):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT id,key,authorized FROM devices WHERE id=?', (dev_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({'found':False}), 404
    return jsonify({'found':True, 'id': row[0], 'key': row[1], 'authorized': bool(row[2])})

@app.route('/record_incident', methods=['POST'])
def record_incident():
    payload = request.json
    dev_id = payload.get('device_id')
    ts = time.time()
    import json as _json
    data = _json.dumps(payload.get('data', {}))
    prev = last_hash()
    entry = f"{dev_id}|{ts}|{data}|{prev}"
    h = hashlib.sha256(entry.encode()).hexdigest()
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('INSERT INTO incidents (device_id,ts,data,prev_hash,hash) VALUES (?,?,?,?,?)', (dev_id, ts, data, prev, h))
    conn.commit()
    conn.close()
    return jsonify({'status':'ok','hash':h})

if __name__ == '__main__':
    init_db()
    app.run(port=5001)
