"""
CSC305A - Graph Theory and Discrete Optimization (Mini Project)
Ransomware Containment: minimum-cost host quarantine

Pipeline:  Input (network.json) -> Graph model -> Algorithms -> Solution -> Output

Graph model
  - Undirected weighted graph G = (V, E)
  - V : hosts, each with a type (gateway, firewall, core, server, appserver, critical,
        switch, pc) and an isolation cost w(v) (business impact of taking it offline)
  - E : network links, each with a capacity (Mbps)
  - I : confirmed infected hosts, C : critical assets (database, payment server)

Suspected hosts
  Ransomware spreads quietly before it is detected. A PC that shares a department switch
  with a confirmed infected host may already be infected, so it is a SUSPECTED host.
  The infection SOURCES are the confirmed infected hosts plus the suspected hosts, and every
  algorithm below works from the sources.

Problem
  Choose a set Q of hosts to quarantine (remove from the network) so that
    (1) containment : no path from a non-quarantined source to any critical asset in G - Q
                      (hard constraint)
    (2) service     : max flow from the gateway to the critical assets, in the part of the
                      network that is still clean, is >= D  (handled with a penalty)
    (3) critical assets can never be quarantined
  minimising  score = isolation cost + PENALTY * (Mbps of service shortfall).

Methods (one story: initial solution -> improvement -> further improvement -> yardstick)
  1. BFS + greedy          : initial solution (cut the cheapest host on each infection path)
  2. Local search          : improves greedy with drop / swap moves
  3. Simulated annealing   : improves local search; random moves, sometimes accepts a worse
                             solution to escape a local optimum
  4. Lower bound           : exact min cut (Ford-Fulkerson / Edmonds-Karp, vertex splitting)
                             for the RELAXED problem without the service constraint. It is a
                             yardstick, not one of the heuristics: no feasible solution can be
                             cheaper, but the cut itself may break the service constraint.
"""

import json
import math
import random
import sys
import time
from collections import defaultdict, deque

INF = 10 ** 9
PENALTY = 1.0   # score units charged per Mbps of service shortfall

# Simulated annealing parameters
SA_T0 = 50.0            # start temperature
SA_COOLING = 0.995      # T is multiplied by this after every iteration (geometric cooling)
SA_ITERATIONS = 4000    # iterations per run
SA_SEEDS = (1, 2, 3, 4, 5)   # one run per seed; the best run is kept

NODE_TYPES = {"gateway", "firewall", "core", "server", "appserver", "critical", "switch", "pc"}


# --------------------------------------------------------------------------
# Random numbers
# --------------------------------------------------------------------------
class MinStd:
    """Park-Miller 'minimal standard' random generator: x -> 48271 * x mod (2^31 - 1).
    We use our own tiny generator (not Python's `random`) so that the web demo, written in
    JavaScript, can produce exactly the same sequence and therefore the same SA results."""
    M = 2 ** 31 - 1

    def __init__(self, seed):
        self.x = seed % self.M or 1

    def random(self):                     # float in (0, 1)
        self.x = self.x * 48271 % self.M
        return self.x / self.M

    def index(self, n):                   # integer in 0 .. n-1
        return int(self.random() * n)


# --------------------------------------------------------------------------
# Graph model
# --------------------------------------------------------------------------
class Network:
    def __init__(self, data):
        self.name = {n["id"]: n["name"] for n in data["nodes"]}
        self.cost = {n["id"]: n["cost"] for n in data["nodes"]}
        self.type = {n["id"]: n["type"] for n in data["nodes"]}
        for v, t in self.type.items():
            if t not in NODE_TYPES:
                raise ValueError(f"{self.name[v]}: unknown node type '{t}'")
        self.nodes = sorted(self.name)
        self.adj = {v: {} for v in self.nodes}          # adjacency list: adj[u][v] = capacity
        for u, v, cap in data["links"]:
            self.adj[u][v] = cap
            self.adj[v][u] = cap
        self.infected = set(data["infected"])           # confirmed infected
        self.critical = set(data["critical"])
        self.gateway = data["gateway"]
        self.demand = data["service_demand"]
        self.suspected = self.find_suspected()
        self.sources = self.infected | self.suspected   # where the infection can start from
        if self.sources & self.critical:
            raise ValueError("A critical asset is already infected - cannot be contained.")

    def find_suspected(self):
        """A PC is suspected if it is linked to a department switch that is also linked to a
        confirmed infected host. Confirmed hosts themselves are not counted again."""
        suspected = set()
        for sw in self.nodes:
            if self.type[sw] != "switch":
                continue
            if any(v in self.infected for v in self.adj[sw]):
                for v in self.adj[sw]:
                    if self.type[v] == "pc" and v not in self.infected:
                        suspected.add(v)
        return suspected

    def label(self, vs):
        return ", ".join(self.name[v] for v in sorted(vs)) if vs else "(none)"


# --------------------------------------------------------------------------
# BFS based routines
# --------------------------------------------------------------------------
def infected_zone(net, Q):
    """All hosts the infection can reach from the sources when hosts in Q are quarantined."""
    start = [s for s in net.sources if s not in Q]
    seen = set(start)
    dq = deque(start)
    while dq:
        u = dq.popleft()
        for v in net.adj[u]:
            if v not in Q and v not in seen:
                seen.add(v)
                dq.append(v)
    return seen


def is_contained(net, Q):
    return not (infected_zone(net, Q) & net.critical)


def shortest_infection_path(net, Q):
    """Shortest path (BFS) from any live source to any critical asset, or None."""
    start = [s for s in sorted(net.sources) if s not in Q]
    parent = {s: None for s in start}
    dq = deque(start)
    while dq:
        u = dq.popleft()
        if u in net.critical:
            path = []
            while u is not None:
                path.append(u)
                u = parent[u]
            return path[::-1]
        for v in sorted(net.adj[u]):
            if v not in Q and v not in parent:
                parent[v] = u
                dq.append(v)
    return None


def operational_hosts(net, Q):
    """Hosts still in service: reachable from the gateway through hosts that are neither
    quarantined nor in the infected zone. A clean PC behind a quarantined switch is NOT
    operational, because nobody can reach it."""
    dead = Q | infected_zone(net, Q)
    if net.gateway in dead:
        return set()
    seen = {net.gateway}
    dq = deque([net.gateway])
    while dq:
        u = dq.popleft()
        for v in net.adj[u]:
            if v not in dead and v not in seen:
                seen.add(v)
                dq.append(v)
    return seen


# --------------------------------------------------------------------------
# Ford-Fulkerson (Edmonds-Karp: augmenting paths found with BFS)
# --------------------------------------------------------------------------
def max_flow(cap, s, t):
    """cap: dict-of-dicts of residual capacities (modified in place)."""
    flow = 0
    while True:
        parent = {s: None}
        dq = deque([s])
        while dq and t not in parent:
            u = dq.popleft()
            for v, c in cap[u].items():
                if c > 0 and v not in parent:
                    parent[v] = u
                    dq.append(v)
        if t not in parent:
            return flow
        b, v = INF, t
        while parent[v] is not None:
            b = min(b, cap[parent[v]][v])
            v = parent[v]
        v = t
        while parent[v] is not None:
            u = parent[v]
            cap[u][v] -= b
            cap[v][u] = cap[v].get(u, 0) + b
            v = u
        flow += b


def flow_in(net, removed):
    """Max flow gateway -> critical assets using only hosts not in `removed`."""
    if net.gateway in removed:
        return 0
    cap = defaultdict(dict)
    for u in net.nodes:
        if u in removed:
            continue
        for v, c in net.adj[u].items():
            if v not in removed:
                cap[u][v] = c
    sink = "T"
    for c in net.critical:
        if c not in removed:
            cap[c][sink] = INF
    return max_flow(cap, net.gateway, sink)


def service_capacity(net, Q):
    """Legitimate capacity left: hosts that are quarantined or infected are unusable."""
    return flow_in(net, Q | infected_zone(net, Q))


def exact_min_cost_cut(net):
    """
    LOWER BOUND. Exact minimum-cost quarantine set for the RELAXED problem: containment only,
    no service constraint. Used as a yardstick, not as one of the heuristics.
    Vertex splitting: v -> (v,in) --w(v)--> (v,out); links get infinite capacity.
    The super source S feeds every infection source. Max-flow = min-cut = minimum total
    isolation cost. Ignores the service constraint, so its cost is a lower bound on the
    cost of any feasible solution (but it may itself break the service constraint).
    """
    cap = defaultdict(dict)
    S, T = "S", "T"
    for v in net.nodes:
        cap[(v, 0)][(v, 1)] = INF if v in net.critical else net.cost[v]
    for u in net.nodes:
        for v in net.adj[u]:
            cap[(u, 1)][(v, 0)] = INF
    for s in net.sources:
        cap[S][(s, 0)] = INF
    for c in net.critical:
        cap[(c, 1)][T] = INF
    value = max_flow(cap, S, T)
    # nodes reachable from S in the residual graph -> min cut
    seen, dq = {S}, deque([S])
    while dq:
        u = dq.popleft()
        for v, c in cap[u].items():
            if c > 0 and v not in seen:
                seen.add(v)
                dq.append(v)
    Q = {v for v in net.nodes if (v, 0) in seen and (v, 1) not in seen}
    return Q, value


# --------------------------------------------------------------------------
# Objective and initial solution (BFS + greedy)
# --------------------------------------------------------------------------
def total_cost(net, Q):
    return sum(net.cost[v] for v in Q)


def evaluate(net, Q):
    """Returns (score, isolation cost, service Mbps). Score = cost + penalty for shortfall."""
    cost = total_cost(net, Q)
    svc = service_capacity(net, Q)
    score = cost + PENALTY * max(0, net.demand - svc)
    return score, cost, svc


def greedy_initial(net, rounds=None):
    """Repeatedly find an infection path and quarantine the cheapest host on it.
    If a list `rounds` is given, each round's (path, chosen host) is appended to it."""
    Q = set()
    while True:
        path = shortest_infection_path(net, Q)
        if path is None:
            return Q
        candidates = [v for v in path if v not in net.critical]
        pick = min(candidates, key=lambda v: (net.cost[v], v))
        if rounds is not None:
            rounds.append((path, pick))
        Q.add(pick)


# --------------------------------------------------------------------------
# Local search (drop / swap), started from the greedy solution
# --------------------------------------------------------------------------
def neighbours(net, Q):
    """All sets one move away from Q, in a fixed order: drop, then swap.
    (No 'add' move: adding a host only raises the cost.) Critical assets are never quarantined."""
    inside = sorted(Q)
    outside = [v for v in net.nodes if v not in Q and v not in net.critical]
    for u in inside:                                       # drop u
        yield ("drop", u, None), Q - {u}
    for u in inside:                                       # swap u -> v
        for v in outside:
            yield ("swap", u, v), (Q - {u}) | {v}


def local_search(net, Q0, moves=None):
    """Best-improvement local search. Every candidate must keep the infection contained.
    If a list `moves` is given, each accepted move (kind, out, in, before, after) is appended."""
    Q = set(Q0)
    best = evaluate(net, Q)[0]
    steps = 0
    while True:
        best_move = None
        for move, cand in neighbours(net, Q):
            # score >= cost, so a candidate whose cost alone is not below `best`
            # cannot improve: skip it without the expensive checks
            if total_cost(net, cand) >= best - 1e-9:
                continue
            if not is_contained(net, cand):
                continue
            f = evaluate(net, cand)[0]
            if f < best - 1e-9:
                best, best_move = f, (move, cand)
        if best_move is None:
            return Q, steps
        (kind, out, inn), cand = best_move
        if moves is not None:
            moves.append((kind, out, inn, evaluate(net, Q)[0], best))
        Q = cand
        steps += 1


# --------------------------------------------------------------------------
# Simulated annealing
# --------------------------------------------------------------------------
def simulated_annealing(net, Q0, seed):
    """Random add / drop / swap moves. A move that breaks containment is rejected.
    A better move is always accepted; a worse one with probability exp(-delta / T).
    T starts at SA_T0 and is multiplied by SA_COOLING every iteration.
    Returns (best Q found, its score, number of accepted moves)."""
    rng = MinStd(seed)
    cache = {}                                   # SA often revisits sets: remember their score

    def score(S):
        key = frozenset(S)
        if key not in cache:
            cache[key] = evaluate(net, S)[0]
        return cache[key]

    Q = set(Q0)
    cur = score(Q)
    best_Q, best = set(Q), cur
    T = SA_T0
    accepted = 0
    for _ in range(SA_ITERATIONS):
        inside = sorted(Q)
        outside = [v for v in net.nodes if v not in Q and v not in net.critical]
        r = rng.random()
        if not inside or r < 1 / 3:                          # add a host
            cand = Q | {outside[rng.index(len(outside))]}
        elif r < 2 / 3:                                      # drop a host
            cand = Q - {inside[rng.index(len(inside))]}
        else:                                                # swap a host
            u = inside[rng.index(len(inside))]
            v = outside[rng.index(len(outside))]
            cand = (Q - {u}) | {v}
        if is_contained(net, cand):
            f = score(cand)
            delta = f - cur
            if delta <= 0 or rng.random() < math.exp(-delta / T):
                Q, cur = cand, f
                accepted += 1
                if cur < best - 1e-9:
                    best_Q, best = set(Q), cur
        T *= SA_COOLING
    return best_Q, best, accepted


def run_annealing(net, Q0):
    """One SA run per seed in SA_SEEDS; returns (best Q, list of per-seed results)."""
    runs = []
    for seed in SA_SEEDS:
        t = time.perf_counter()
        Q, f, acc = simulated_annealing(net, Q0, seed)
        runs.append({"seed": seed, "Q": Q, "score": f, "accepted": acc,
                     "ms": (time.perf_counter() - t) * 1000})
    best = min(runs, key=lambda r: r["score"])            # first seed wins a tie
    return best["Q"], runs


# --------------------------------------------------------------------------
# Solve with every method
# --------------------------------------------------------------------------
def timed(f, *args):
    t = time.perf_counter()
    out = f(*args)
    return out, (time.perf_counter() - t) * 1000


def solve(net):
    """Runs the four methods in story order; returns the solutions, traces and times (ms)."""
    R = {"rounds": [], "moves": []}
    R["greedy"], R["t_greedy"] = timed(greedy_initial, net, R["rounds"])
    (R["ls"], _), R["t_ls"] = timed(local_search, net, R["greedy"], R["moves"])
    (R["sa"], R["sa_runs"]), R["t_sa"] = timed(run_annealing, net, R["ls"])
    (R["lb"], _), R["t_lb"] = timed(exact_min_cost_cut, net)
    return R


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------
CONCEPTS = [
    ("Weighted graph representation", "hosts = vertices with isolation costs, links = edges with capacities"),
    ("Connectivity / BFS", "infected zone, containment check, operational hosts"),
    ("Shortest paths (BFS)", "greedy: shortest infection path in each round"),
    ("Network flows", "max flow for remaining bandwidth; max-flow min-cut for the lower bound"),
]


def summary(net, Q):
    score, cost, svc = evaluate(net, Q)
    return {"score": score, "cost": cost, "svc": svc, "met": svc >= net.demand,
            "zone": len(infected_zone(net, Q)), "oper": len(operational_hosts(net, Q)),
            "contained": is_contained(net, Q)}


def fmt_score(x):
    return f"{x:g}"


def pct(old, new):
    """Percentage by which `new` is lower than `old`."""
    return 100 * (old - new) / old if old else 0.0


def run(net):
    print("=== Ransomware Containment: minimum-cost quarantine ===")
    print("Graph theory concepts used:")
    for c, where in CONCEPTS:
        print(f"  - {c:<31}: {where}")
    print(f"\nHosts: {len(net.nodes)}   Links: {sum(len(a) for a in net.adj.values()) // 2}")
    print(f"Confirmed infected : {net.label(net.infected)}")
    print(f"Suspected          : {net.label(net.suspected)}")
    print(f"Infection sources  : {len(net.sources)} hosts (confirmed + suspected)")
    print(f"Critical           : {net.label(net.critical)}")
    print(f"Gateway            : {net.name[net.gateway]}")
    print(f"Healthy service capacity (no attack): {flow_in(net, set())} Mbps, "
          f"demand: {net.demand} Mbps")

    R = solve(net)

    print("\n--- 1. Initial solution: BFS + greedy "
          "(shortest infection path, cut the cheapest host on it) ---")
    if not R["rounds"]:
        print("No infection path reaches a critical asset.")
    for i, (path, pick) in enumerate(R["rounds"], 1):
        print(f"Round {i}: {' -> '.join(net.name[v] for v in path)}")
        print(f"         cut {net.name[pick]} (cost {net.cost[pick]})")

    print("\n--- 2. Local search from the greedy solution (drop / swap moves) ---")
    print(f"Start score {fmt_score(evaluate(net, R['greedy'])[0])}")
    for kind, out, inn, before, after in R["moves"]:
        what = f"drop {net.name[out]}" if kind == "drop" else f"swap {net.name[out]} -> {net.name[inn]}"
        print(f"    {what:<38} score {fmt_score(before)} -> {fmt_score(after)}")
    print(f"{len(R['moves'])} improving move(s); no drop or swap improves further.")

    print(f"\n--- 3. Simulated annealing (T0={SA_T0:g}, cooling={SA_COOLING}, "
          f"{SA_ITERATIONS} iterations, started from the local search result) ---")
    for r in R["sa_runs"]:
        s = summary(net, r["Q"])
        print(f"Seed {r['seed']}: {net.label(r['Q'])} (cost {s['cost']}, service {s['svc']}, "
              f"score {fmt_score(r['score'])}, {r['accepted']} accepted moves, {r['ms']:.1f} ms)")

    print("\n--- 4. Lower bound: exact min cut (Ford-Fulkerson, containment only) ---")
    print("Exact for the relaxed problem without the service constraint: no feasible solution")
    print("can cost less, but this cut itself may break the service demand.")

    rows = [("Greedy (initial)", R["greedy"], R["t_greedy"]),
            ("Local search", R["ls"], R["t_ls"]),
            ("Simulated annealing", R["sa"], R["t_sa"]),
            ("Lower bound (exact min cut)", R["lb"], R["t_lb"])]
    print("\n=== Comparison ===")
    print(f"{'Method':<29}{'Cost':>6}{'Service':>9}{'Met?':>6}{'Score':>7}{'Zone':>6}"
          f"{'Oper.':>7}{'Time(ms)':>10}  Quarantined hosts")
    S = {}
    for nm, Q, ms in rows:
        s = S[nm] = summary(net, Q)
        print(f"{nm:<29}{s['cost']:>6}{s['svc']:>9}{('yes' if s['met'] else 'no'):>6}"
              f"{fmt_score(s['score']):>7}{s['zone']:>6}{s['oper']:>4}/{len(net.nodes):<2}"
              f"{ms:>10.2f}  {net.label(Q)}")
    print("Zone = hosts in the infected zone. Oper. = hosts still reachable from the gateway.")

    g, l, a, b = (S[r[0]] for r in rows)
    print("\n=== Summary ===")
    print(f"1. Local search improved on greedy: cost {g['cost']} -> {l['cost']} "
          f"({pct(g['score'], l['score']):.1f}% lower score).")
    print(f"2. Simulated annealing improved on local search: cost {l['cost']} -> {a['cost']} "
          f"({pct(l['score'], a['score']):.1f}% lower score), service {a['svc']} Mbps "
          f"({'meets' if a['met'] else 'does NOT meet'} the {net.demand} Mbps demand).")
    if b["met"]:
        print(f"3. The lower-bound cut (cost {b['cost']}) also meets the demand ({b['svc']} Mbps), "
              f"so here it is a feasible optimum.")
    else:
        print(f"3. The lower-bound cut is cheaper (cost {b['cost']}) but leaves only {b['svc']} Mbps "
              f"of the {net.demand} Mbps demand.")
        print("   The exact method alone cannot solve the real problem, which is why the heuristics are needed.")
    return R


# --------------------------------------------------------------------------
# Random enterprise-network generator (for testing and benchmarking)
# --------------------------------------------------------------------------
def generate(seed, depts=5, hosts_per=5, demand=600):
    """Layered enterprise topology: gateway - firewall - core switches - servers/app servers -
    critical assets, plus department switches with workstations (some dual-homed)."""
    rnd = random.Random(seed)
    nodes, links = [], []

    def add(name, kind, cost):
        nodes.append({"id": len(nodes), "name": name, "type": kind, "cost": cost})
        return len(nodes) - 1

    gw, fw = add("Gateway", "gateway", 10), add("Firewall", "firewall", 9)
    cores = [add(f"Core{i + 1}", "core", rnd.randint(8, 10)) for i in range(3)]
    links.append([gw, fw, 1000])
    for c in cores:
        links.append([fw, c, 1000])
    for a in range(3):
        for b in range(a + 1, 3):
            if rnd.random() < 0.7:
                links.append([cores[a], cores[b], 1000])
    servers = [add(f"Server{i + 1}", "server", rnd.randint(4, 8)) for i in range(4)]
    for s in servers:
        for c in rnd.sample(cores, 2):
            links.append([s, c, 500])
    apps = [add("AppServer1", "appserver", rnd.randint(5, 8)),
            add("AppServer2", "appserver", rnd.randint(5, 8))]
    for a in apps:
        for c in rnd.sample(cores, 2):
            links.append([a, c, 1000])
    db, pay = add("Database", "critical", 0), add("PaymentServer", "critical", 0)
    for a in apps:
        links += [[a, db, 1000], [a, pay, 1000]]
    for s in rnd.sample(servers, 2):
        links.append([s, db, 300])
    hosts, switches = [], []
    for d in range(depts):
        sw = add(f"Switch{d + 1}", "switch", rnd.randint(3, 6))
        for c in rnd.sample(cores, 2):
            links.append([sw, c, 1000])
        for h in range(hosts_per):
            pc = add(f"PC{d + 1}.{h + 1}", "pc", rnd.randint(1, 3))
            hosts.append(pc)
            links.append([pc, sw, 100])
            if switches and rnd.random() < 0.25:          # dual-homed workstation
                links.append([pc, rnd.choice(switches), 100])
        switches.append(sw)
    infected = rnd.sample(hosts, 3)
    for i in infected:                                     # infected PCs keep their normal cost
        nodes[i]["name"] = "Infected-" + nodes[i]["name"]
    return {"nodes": nodes, "links": links, "infected": infected,
            "critical": [db, pay], "gateway": gw, "service_demand": demand}


def benchmark():
    print("=== Benchmark: random enterprise networks (10 seeds per size, demand 600 Mbps) ===")
    print(f"Suspected rule on. SA: {len(SA_SEEDS)} seeds x {SA_ITERATIONS} iterations, best kept.")
    print(f"{'Hosts':>5}{'Greedy':>8}{'LS':>7}{'SA':>7}{'LB':>7}{'LSvsG%':>8}{'SAvsLS%':>9}"
          f"{'SAgap%':>8}{'LSok':>6}{'SAok':>6}{'LBok':>6}{'t_gr':>7}{'t_LS':>7}{'t_SA':>8}{'t_LB':>7}")
    for depts in (3, 5, 8, 12):
        rows = []
        for seed in range(10):
            net = Network(generate(seed, depts=depts, demand=600))
            R = solve(net)
            g, l, s, b = (evaluate(net, R[k]) for k in ("greedy", "ls", "sa", "lb"))
            rows.append((len(net.nodes), g[1], l[1], s[1], b[1],
                         l[2] >= net.demand, s[2] >= net.demand, b[2] >= net.demand,
                         R["t_greedy"], R["t_ls"], R["t_sa"], R["t_lb"]))
        n = len(rows)
        avg = lambda i: sum(r[i] for r in rows) / n
        cnt = lambda i: f"{sum(1 for r in rows if r[i])}/{n}"
        print(f"{rows[0][0]:>5}{avg(1):>8.1f}{avg(2):>7.1f}{avg(3):>7.1f}{avg(4):>7.1f}"
              f"{pct(avg(1), avg(2)):>8.1f}{pct(avg(2), avg(3)):>9.1f}{100 * (avg(3) - avg(4)) / avg(4) + 0.0:>8.1f}"
              f"{cnt(5):>6}{cnt(6):>6}{cnt(7):>6}"
              f"{avg(8):>7.2f}{avg(9):>7.1f}{avg(10):>8.1f}{avg(11):>7.2f}")
    print("\nGreedy / LS / SA / LB = average total isolation cost (LB = lower bound, exact min cut).")
    print("LSvsG% = LS cost below greedy. SAvsLS% = SA cost below LS. SAgap% = SA cost above the")
    print("lower bound. LSok / SAok / LBok = instances whose solution meets the 600 Mbps demand.")
    print("Times are average ms per instance.")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    args = sys.argv[1:]
    if args and args[0] == "--benchmark":
        benchmark()
    elif args and args[0] == "--generate":          # --generate SEED out.json [depts] [demand]
        depts = int(args[3]) if len(args) > 3 else 5
        demand = int(args[4]) if len(args) > 4 else 600
        with open(args[2], "w") as f:
            json.dump(generate(int(args[1]), depts=depts, demand=demand), f, indent=1)
        print(f"Wrote random network (seed {args[1]}) to {args[2]}")
    else:
        path = args[0] if args else "network.json"
        with open(path) as f:
            run(Network(json.load(f)))


if __name__ == "__main__":
    main()
