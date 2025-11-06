# Arquitetura de Segurança Blockchain + IoT

Este repositório contém uma arquitetura funcional para **mitigação de ataques em redes IoT** utilizando:

* **Gateway de Segurança** com autenticação + controle dinâmico de requisições
* **Ledger Blockchain (permissionado simplificado)** para registro imutável de incidentes
* **Backend Web** para receber dados dos dispositivos
* **Simuladores de dispositivos legítimos e atacantes** para testes de carga e defesa

A proposta permite **detectar, limitar e bloquear** tráfego malicioso em tempo real, mantendo **dispositivos legítimos operando normalmente**.

---

## 🧱 Componentes do Sistema

| Componente                                 | Porta | Descrição                                                           |
| ------------------------------------------ | ----- | ------------------------------------------------------------------- |
| `ledger.py`                                | 5001  | Ledger permissionado simplificado (SQLite + hash encadeado)         |
| `gateway.py`                               | 5000  | Gateway de segurança (autenticação, rate limit, bloqueio)           |
| `server.py`                                | 5002  | Backend de aplicação que recebe os dados válidos                    |
| `device_sim.py`                            | -     | Simulador de dispositivos IoT legítimos                             |
| `attack_sim.py` / `attack_sim_profiled.py` | -     | Simuladores de ataque DoS/DDoS                                      |
| `analyze_gateway.py`                       | -     | Gera CSVs + gráficos (RPS, códigos HTTP) a partir do log do gateway |

---

## 🔐 Fluxo de Operação

1. Dispositivos se **registram** no ledger (com ID + chave secreta)
2. Enviam dados para o **Gateway**, assinando com **HMAC-SHA256**
3. Gateway valida:

   * Autorização no ledger
   * Assinatura HMAC
   * Estado de bloqueio
4. Aplica **GRACE** (tolerância inicial), **Token Bucket** (rate limiting) e **Escalonamento** para bloqueio
5. Encaminha dados válidos ao backend
6. Registra incidentes (falhas, abuso, bloqueio, DoS) no **ledger imutável**

---

## ⚙️ Parâmetros Importantes no Gateway

| Param              | Significado                                                  |
| ------------------ | ------------------------------------------------------------ |
| `GRACE_SECONDS`    | Janela inicial sem rate limit (evita falso positivo em boot) |
| `DEFAULT_RATE`     | Requisições permitidas por segundo (por device)              |
| `DEFAULT_CAPACITY` | Pico tolerado (burst) antes de limitar                       |
| `RL_ESCALATE`      | Número de excessos necessários para bloquear                 |
| `BLOCK_DURATION`   | Tempo de bloqueio após detecção de ataque                    |

---

## ▶️ Como Executar

### 1) Iniciar Ledger + Gateway + Backend

```bash
python ledger.py
python gateway.py *> gateway.log
python server.py
```

### 2) Rodar Dispositivos Legítimos

```bash
python device_sim.py
```

### 3) Rodar Ataque (opcional)

```bash
python attack_sim.py
```

### 4) Analisar Resultados

```bash
python analyze_gateway.py gateway.log
```

Saídas geradas:

* `raw_requests.csv`
* `agg_per_second.csv`
* `plot_rps.png`
* `plot_codes_per_sec.png`

---

## 📊 Cenários Recomendados para Avaliação

| Cenário       | Descrição                     | Resultado Esperado                                 |
| ------------- | ----------------------------- | -------------------------------------------------- |
| Normal        | Apenas `device_sim.py`        | Baixo RTT, 200 OK estável                          |
| Sob Ataque    | Executar `attack_sim.py`      | Elevação de 429 + bloqueios 403                    |
| Com Mitigação | Ajustar parâmetros do gateway | Menor impacto no backend e legitimidade preservada |

---

## 📡 Extensões Possíveis

* Integração com **Hyperledger Fabric** ao invés de SQLite
* Rate-limiting **dinâmico adaptativo** (baseado em anomalias)
* Modelos de **detecção por ML** no gateway

---

## 🧑‍💻 Autor / Mestrado

Este projeto faz parte do trabalho de pesquisa sobre **Arquitetura de Segurança Baseada em Blockchain para Mitigação de Ataques em Redes IoT em Cidades Inteligentes**.

Universidade Federal de Sergipe - UFS

---

## 📄 Licença

Uso acadêmico e educacional permitido.
