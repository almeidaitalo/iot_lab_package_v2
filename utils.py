# utils.py — utilitários de segurança e controle de fluxo
import hmac
import hashlib
import time
import threading

def sign_message(key: str, message: str) -> str:
    """Retorna assinatura HMAC-SHA256 em hex. Baixo custo para IoT edge."""
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()

class TokenBucket:
    """Implementação simples de token bucket thread-safe.
rate: tokens gerados por segundo; capacity: estouro máximo acumulado.
consume(1.0) retorna True se há tokens para a operação; caso contrário, False.
"""
    def __init__(self, rate_per_sec: float, capacity: float):
        self.rate = rate_per_sec
        self.capacity = capacity
        self._tokens = capacity
        self._last = time.time()
        self._lock = threading.Lock()

    def consume(self, tokens: float = 1.0) -> bool:
        with self._lock:
            now = time.time()
            elapsed = now - self._last
            self._last = now
            # repõe tokens acumulados pela taxa, sem ultrapassar a capacidade
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False
