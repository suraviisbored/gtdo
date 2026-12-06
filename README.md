# Ransomware containment

CSC305A mini project (Graph Theory and Discrete Optimization).

Ransomware has infected some machines in a company network. We choose which hosts to quarantine (disconnect) so the infection cannot reach the critical servers, while keeping customer traffic flowing to those servers, at the lowest total isolation cost.

## Problem formulation

**Inputs**
- A network of hosts. Each host has a type (gateway, firewall, core, server, appserver, critical, switch, pc) and an isolation cost: the business impact of taking it offline.
- Links between hosts, each with a capacity in Mbps.
- The confirmed infected hosts, the critical assets (Database, PaymentServer), the gateway, and the service demand D (600 Mbps).

**Infection sources.** Ransomware spreads quietly before it is detected, so every PC on a department switch shared with a confirmed infected host is **suspected**. Sources = confirmed + suspected hosts. The sample has 3 confirmed and 7 suspected, so 10 sources.

**Decision.** A set Q of hosts to quarantine. Quarantining removes the host and all its links.

**Objective.** Minimise score = Σ isolation cost of Q + 1 × (Mbps of service shortfall below D).

**Constraints**
1. **Containment (hard):** after removing Q, no source can reach a critical asset.
2. **Service (soft, penalised):** the max flow from the gateway to the critical assets, using only hosts that are neither quarantined nor infected, should be at least D.
3. **Critical assets** can never be quarantined.

**Outputs.** For each method: the quarantined hosts, cost, remaining service (Mbps), whether the demand is met, score, infected zone size, operational hosts (hosts still reachable from the gateway), and run time.

## Graph model

Hosts are vertices, weighted by isolation cost. Links are undirected edges, weighted by capacity. The problem combines a **minimum-weight vertex cut** (containment) with a **max-flow** requirement (service).

**The sample network** (`network.json`): 43 hosts, 61 links, 5 departments. Switch3 and Switch4 cost 12 and their PCs cost 4, because these are high-value departments (TODO: name the two departments). This makes cutting whole departments expensive, so the cheapest containment and the service requirement pull in different directions.

## Methods

| # | Method | What it is for |
|---|---|---|
| 1 | **BFS + greedy** | Initial solution: repeatedly find the shortest infection path and quarantine its cheapest host. |
| 2 | **Local search** | Improves the greedy solution with drop and swap moves, keeping containment at every step. |
| 3 | **Simulated annealing** | Improves further: random add / drop / swap moves that sometimes accept a worse set, to escape the local optimum. Uses 5 fixed seeds; the best run is kept. |
| 4 | **Lower bound: exact min cut** | Ford-Fulkerson (Edmonds-Karp) with vertex splitting. Exact for the relaxed problem without the service constraint, so it is a yardstick: no feasible answer can be cheaper. On the sample, this cut breaks the service demand, which is why the heuristics are needed. |

## Graph theory concepts

| Concept | Where it is used |
|---|---|
| Weighted graph representation | Hosts as vertices with isolation costs; links as edges with capacities |
| Connectivity / BFS | Infected zone, containment check, operational hosts |
| Shortest paths (BFS) | Greedy: the shortest infection path in each round |
| Network flows | Max flow for the remaining bandwidth; max-flow min-cut for the lower bound |

## Run

Python 3, standard library only.

Solve the sample network:

```bash
python3 ransomware_containment.py
```

Solve any network in the same JSON format:

```bash
python3 ransomware_containment.py my_network.json
```

Write a random network (arguments: seed, output file, departments, demand):

```bash
python3 ransomware_containment.py --generate 7 out.json 5 600
```

Run the benchmark (random networks with 3, 5, 8 and 12 departments, 10 seeds each, demand 600 Mbps):

```bash
python3 ransomware_containment.py --benchmark
```

All random choices use fixed seeds, so every run gives the same quarantine sets; only the times change.

## Web demo

Open `docs/index.html` directly in a browser (one self-contained file, no build step). Its Sample is the same network as `network.json` and gives the same results as the Python program. Click a method button to see its quarantine, or press ▶ Play / ▶ Play all to watch the methods run. Click a PC to mark it infected or clean. To host the page, enable GitHub Pages from branch `main`, folder `/docs`.

## Files

| Path | What it is |
|---|---|
| `ransomware_containment.py` | All four methods, the random network generator and the benchmark |
| `network.json` | The sample network |
| `docs/index.html` | Interactive demo |
| `RESULTS.md` | Output of a full run, comparison tables, and a checklist for the report and slides |
