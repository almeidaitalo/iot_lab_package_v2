# server.py — backend  que recebe dados do gateway
from flask import Flask, request, jsonify
import time
app = Flask(__name__)

@app.route('/data', methods=['POST'])
def data():
    ts = time.time()
    # Em aplicações reais, processar/armazenar payload (DB, fila, etc.)
    payload = request.json
    return jsonify({'status':'received','ts':ts,'payload_len': len(str(payload))})

if __name__ == '__main__':
    app.run(port=5002)
