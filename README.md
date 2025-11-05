IoT Lab Package v2
==================
Novidades nesta versão:
- gateway.py com parâmetros mais permissivos para dispositivos legítimos:
  DEFAULT_RATE=2.0, DEFAULT_CAPACITY=4.0, RL_ESCALATE=10, BLOCK_DURATION=120
- Cooldown dos rl_hits (COOL_DOWN=30s): se o dispositivo fica comportado, o contador zera.
- Grace period (GRACE_SECONDS=15): nos primeiros segundos do device, não penaliza picos de arranque.
- Endpoints administrativos:
  * POST /admin/reset            -> limpa flags e buckets
  * POST /admin/unblock/<dev_id> -> desbloqueia um device específico
  * GET  /status                 -> estado dos devices
- attack_sim_profiled.py: ataca IDs definidos ("dev-0", "dev-1", ...), útil para demonstrar 403 rapidamente.

Como usar (Windows PowerShell):
1) Extraia o zip em C:\Users\Ítalo\iot_lab_v2 (ou pasta de sua preferência).
2) Crie e ative venv, instale requisitos:
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
3) Em três janelas separadas:
   python ledger.py
   python server.py
   python gateway.py
4) Em outra janela:
   python device_sim.py
5) Para demonstrar ataque:
   # perfis definidos (dev-0..4)
   python attack_sim_profiled.py
   # ou o burst genérico
   python attack_sim.py

Dicas:
- Para limpar estado sem reiniciar: curl -X POST http://127.0.0.1:5000/admin/reset
- Para desbloquear um device específico: curl -X POST http://127.0.0.1:5000/admin/unblock/dev-0
- Para ver estado: curl http://127.0.0.1:5000/status
