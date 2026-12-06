# Results

Every number below comes from one clean run of the final code (Python 3.13):
- `python3 ransomware_containment.py`
- `python3 ransomware_containment.py --benchmark`

Quarantine sets, costs, service values and host counts are deterministic (fixed seeds). Times in ms change from run to run.

**Web demo check.** In headless Chromium, the page's Sample gives the same quarantine sets, costs, service, scores, zone sizes, operational counts and per-seed annealing results (including accepted-move counts) as Python. `node --check` passes, and there are no console errors at 1440×900 or 1366×768.

## 1. Full console output: sample (`network.json`)

```
=== Ransomware Containment: minimum-cost quarantine ===
Graph theory concepts used:
  - Weighted graph representation  : hosts = vertices with isolation costs, links = edges with capacities
  - Connectivity / BFS             : infected zone, containment check, operational hosts
  - Shortest paths (BFS)           : greedy: shortest infection path in each round
  - Network flows                  : max flow for remaining bandwidth; max-flow min-cut for the lower bound

Hosts: 43   Links: 61
Confirmed infected : Infected-PC3.2, Infected-PC3.5, Infected-PC4.2
Suspected          : PC3.1, PC3.3, PC3.4, PC4.1, PC4.3, PC4.4, PC4.5
Infection sources  : 10 hosts (confirmed + suspected)
Critical           : Database, PaymentServer
Gateway            : Gateway
Healthy service capacity (no attack): 1000 Mbps, demand: 600 Mbps

--- 1. Initial solution: BFS + greedy (shortest infection path, cut the cheapest host on it) ---
Round 1: PC3.1 -> Switch3 -> Core1 -> Server2 -> Database
         cut Server2 (cost 4)
Round 2: PC3.1 -> Switch3 -> Core1 -> Server4 -> Database
         cut PC3.1 (cost 4)
Round 3: Infected-PC3.2 -> Switch3 -> Core1 -> Server4 -> Database
         cut Infected-PC3.2 (cost 4)
Round 4: PC3.3 -> Switch3 -> Core1 -> Server4 -> Database
         cut PC3.3 (cost 4)
Round 5: PC3.4 -> Switch3 -> Core1 -> Server4 -> Database
         cut PC3.4 (cost 4)
Round 6: Infected-PC3.5 -> Switch3 -> Core1 -> Server4 -> Database
         cut Infected-PC3.5 (cost 4)
Round 7: PC4.1 -> Switch4 -> Core1 -> Server4 -> Database
         cut PC4.1 (cost 4)
Round 8: Infected-PC4.2 -> Switch4 -> Core1 -> Server4 -> Database
         cut Infected-PC4.2 (cost 4)
Round 9: PC4.3 -> Switch4 -> Core1 -> Server4 -> Database
         cut PC4.3 (cost 4)
Round 10: PC4.4 -> Switch2 -> Core1 -> Server4 -> Database
         cut Switch2 (cost 3)
Round 11: PC4.4 -> Switch4 -> Core1 -> Server4 -> Database
         cut PC4.4 (cost 4)
Round 12: PC4.5 -> Switch4 -> Core1 -> Server4 -> Database
         cut PC4.5 (cost 4)

--- 2. Local search from the greedy solution (drop / swap moves) ---
Start score 47
    drop Server2                           score 47 -> 43
    drop Switch2                           score 43 -> 40
2 improving move(s); no drop or swap improves further.

--- 3. Simulated annealing (T0=50, cooling=0.995, 4000 iterations, started from the local search result) ---
Seed 1: Core1, Core3, Switch4, PC5.4 (cost 35, service 1000, score 35, 425 accepted moves, 34.6 ms)
Seed 2: Switch2, Switch3, Switch4 (cost 27, service 1000, score 27, 394 accepted moves, 39.3 ms)
Seed 3: Switch2, Switch3, Switch4 (cost 27, service 1000, score 27, 378 accepted moves, 36.1 ms)
Seed 4: Switch2, Switch3, Switch4 (cost 27, service 1000, score 27, 388 accepted moves, 38.9 ms)
Seed 5: Switch2, Switch3, Switch4 (cost 27, service 1000, score 27, 352 accepted moves, 38.3 ms)

--- 4. Lower bound: exact min cut (Ford-Fulkerson, containment only) ---
Exact for the relaxed problem without the service constraint: no feasible solution
can cost less, but this cut itself may break the service demand.

=== Comparison ===
Method                         Cost  Service  Met?  Score  Zone  Oper.  Time(ms)  Quarantined hosts
Greedy (initial)                 47     1000   yes     47     0  26/43      0.35  Server2, Switch2, PC3.1, Infected-PC3.2, PC3.3, PC3.4, Infected-PC3.5, PC4.1, Infected-PC4.2, PC4.3, PC4.4, PC4.5
Local search                     40     1000   yes     40     0  33/43      2.10  PC3.1, Infected-PC3.2, PC3.3, PC3.4, Infected-PC3.5, PC4.1, Infected-PC4.2, PC4.3, PC4.4, PC4.5
Simulated annealing              27     1000   yes     27    10  25/43    187.19  Switch2, Switch3, Switch4
Lower bound (exact min cut)      20        0    no    620    37   0/43      0.61  Server2, Server4, AppServer1, AppServer2
Zone = hosts in the infected zone. Oper. = hosts still reachable from the gateway.

=== Summary ===
1. Local search improved on greedy: cost 47 -> 40 (14.9% lower score).
2. Simulated annealing improved on local search: cost 40 -> 27 (32.5% lower score), service 1000 Mbps (meets the 600 Mbps demand).
3. The lower-bound cut is cheaper (cost 20) but leaves only 0 Mbps of the 600 Mbps demand.
   The exact method alone cannot solve the real problem, which is why the heuristics are needed.
```

## 2. The steps on the sample

### Greedy rounds (initial solution)

| Round | Shortest infection path (BFS) | Quarantined | Cost |
|---|---|---|---|
| 1 | PC3.1 → Switch3 → Core1 → Server2 → Database | Server2 | 4 |
| 2 | PC3.1 → Switch3 → Core1 → Server4 → Database | PC3.1 | 4 |
| 3 | Infected-PC3.2 → Switch3 → Core1 → Server4 → Database | Infected-PC3.2 | 4 |
| 4 | PC3.3 → Switch3 → Core1 → Server4 → Database | PC3.3 | 4 |
| 5 | PC3.4 → Switch3 → Core1 → Server4 → Database | PC3.4 | 4 |
| 6 | Infected-PC3.5 → Switch3 → Core1 → Server4 → Database | Infected-PC3.5 | 4 |
| 7 | PC4.1 → Switch4 → Core1 → Server4 → Database | PC4.1 | 4 |
| 8 | Infected-PC4.2 → Switch4 → Core1 → Server4 → Database | Infected-PC4.2 | 4 |
| 9 | PC4.3 → Switch4 → Core1 → Server4 → Database | PC4.3 | 4 |
| 10 | PC4.4 → Switch2 → Core1 → Server4 → Database | Switch2 | 3 |
| 11 | PC4.4 → Switch4 → Core1 → Server4 → Database | PC4.4 | 4 |
| 12 | PC4.5 → Switch4 → Core1 → Server4 → Database | PC4.5 | 4 |
| | | **Total** | **47** |

### Local search moves (from the greedy set, drop / swap)

| Move | Score |
|---|---|
| start (greedy set) | 47 |
| drop Server2 | 47 → 43 |
| drop Switch2 | 43 → 40 |

After these two drops, no drop or swap improves the score. The result is the 10 source PCs (PC3.1–PC3.5, PC4.1–PC4.5), cost 40.

### Simulated annealing, per seed (T0 = 50, cooling 0.995, 4000 iterations, started from the local search set)

| Seed | Quarantined | Cost | Service (Mbps) | Score | Accepted moves |
|---|---|---|---|---|---|
| 1 | Core1, Core3, Switch4, PC5.4 | 35 | 1000 | 35 | 425 |
| 2 | Switch2, Switch3, Switch4 | 27 | 1000 | 27 | 394 |
| 3 | Switch2, Switch3, Switch4 | 27 | 1000 | 27 | 378 |
| 4 | Switch2, Switch3, Switch4 | 27 | 1000 | 27 | 388 |
| 5 | Switch2, Switch3, Switch4 | 27 | 1000 | 27 | 352 |

The best run (seed 2, first of the four with score 27) is kept.

## 3. Benchmark (`--benchmark`)

```
=== Benchmark: random enterprise networks (10 seeds per size, demand 600 Mbps) ===
Suspected rule on. SA: 5 seeds x 4000 iterations, best kept.
Hosts  Greedy     LS     SA     LB  LSvsG%  SAvsLS%  SAgap%  LSok  SAok  LBok   t_gr   t_LS    t_SA   t_LB
   31    21.5   20.3   11.4   11.4     5.6     43.8     0.0 10/10 10/10 10/10   0.10    0.6   145.4   0.22
   43    25.8   24.4   15.8   15.8     5.4     35.2     0.0 10/10 10/10 10/10   0.15    1.0   190.7   0.36
   61    31.9   30.7   20.6   18.9     3.8     32.9     9.0 10/10 10/10  8/10   0.24    2.7   275.8   0.55
   85    37.9   36.7   24.5   18.8     3.2     33.2    30.3 10/10 10/10  6/10   0.36    6.0   368.9   0.75

Greedy / LS / SA / LB = average total isolation cost (LB = lower bound, exact min cut).
LSvsG% = LS cost below greedy. SAvsLS% = SA cost below LS. SAgap% = SA cost above the
lower bound. LSok / SAok / LBok = instances whose solution meets the 600 Mbps demand.
Times are average ms per instance.
```

**Reading the benchmark**
- **Local search on its own improves greedy only a little: 3.2–5.6%.** It only drops or swaps one host at a time from the greedy set, so it removes greedy's redundant cuts but cannot restructure the solution.
- **Simulated annealing does most of the improvement: 32.9–43.8% cheaper than local search** at every size.
- At 31 and 43 hosts, SA's average cost equals the lower bound (gap 0.0%), and the lower-bound cut meets the demand in all 10 instances. In those instances SA reaches the containment optimum and the service constraint costs nothing extra.
- At 61 and 85 hosts, the lower-bound cut breaks the demand in 2/10 and 4/10 instances (LBok 8/10, 6/10). In those instances no heuristic can reach the bound and still meet the demand, so part of SA's 9.0% and 30.3% gap is the price of meeting the demand, not heuristic weakness.
- LS and SA meet the demand in every instance (10/10 at every size).
- Run time: SA takes 145–369 ms per instance; greedy, LS and the lower bound each take a few ms or less.

## 4. Comparison of solutions (ready to paste)

Sample network, demand 600 Mbps:

| Method | Role | Quarantined hosts | Cost | Service (Mbps) | Demand met | Score | Infected zone | Operational hosts | Time (ms) |
|---|---|---|---|---|---|---|---|---|---|
| BFS + greedy | Initial solution | Server2, Switch2 + 10 source PCs | 47 | 1000 | yes | 47 | 0 | 26 / 43 | 0.35 |
| Local search | Improvement | 10 source PCs | 40 | 1000 | yes | 40 | 0 | 33 / 43 | 2.10 |
| Simulated annealing | Further improvement | Switch2, Switch3, Switch4 | **27** | 1000 | yes | **27** | 10 | 25 / 43 | 187.19 |
| Lower bound (exact min cut) | Yardstick (containment only) | Server2, Server4, AppServer1, AppServer2 | 20 | **0** | **no** | 620 | 37 | 0 / 43 | 0.61 |

- Initial → improved: cost 47 → 40 (local search, 14.9%) → 27 (simulated annealing, 32.5% below local search; 42.6% below greedy).
- The lower bound is 7 cheaper than SA but disconnects the critical assets from the gateway (0 of 600 Mbps; 0 hosts operational).

## 5. Things that did not go as planned or are worth flagging

- **Cost 27 is in fact optimal on the sample.** A separate exhaustive branch-and-bound check (a scratch script, *not* part of the submitted program) searched every quarantine set that could beat 27. It confirmed that no set cheaper than 27 both contains the infection and meets the 600 Mbps demand. Output: `network.json optimum feasible cost 27 Switch2, Switch3, Switch4 4245 nodes, 0.1s`. If you want to claim "optimal" in the report, we should add this check to the program; otherwise say "best found".
- **Local search on the sample ends at the same set as quarantining all 10 sources** (cost 40). It only removes greedy's two redundant cuts (Server2, Switch2).
- **Without multi-start, local search is weak.** In the benchmark it improves greedy by only 3.2–5.6%. The previous version, which also started from the exact cut, showed 18.7–47.0%. Simulated annealing now carries the improvement story.
- **Simulated annealing is much slower than local search:** 187.19 ms against 2.10 ms on the sample (about 90 times), and 145–369 ms against 0.6–6.0 ms in the benchmark.
- **Seed 1 does worse than the others:** it ends at cost 35 (Core1, Core3, Switch4, PC5.4); seeds 2–5 find 27. This is why we keep the best of 5 seeds.
- **Expected results (A6): no differences.** Greedy 12 rounds, cost 47; local search drop Server2, drop Switch2 → 10 PCs, cost 40; SA cost 27 (seeds 2–5), seed 1 at 35; lower bound Server2, Server4, AppServer1, AppServer2, cost 20, 0 Mbps.
- **Web layout:** dual-homed PCs (PC4.4 → Switch2, PC5.4 → Switch2) sit with their own department, so their second link crosses to the Switch2 block, as specified.

## 6. Checklist for the report and slides

### 6.1 Numbers that change

The "Old value" column lists values from both earlier versions; whichever is in your document, replace it with the new value.

| Where | Old value | New value |
|---|---|---|
| Sample network description | Switch3 = 4, Switch4 = 5, PCs 1–3, infected PCs 8–9 or 2 | Switch3 = Switch4 = **12**; every PC on Switch3 / Switch4 = **4**; still 43 hosts, 61 links, demand 600; 3 confirmed + 7 suspected = **10 sources** |
| Greedy (initial) cost | 23 (first version) / 21 (second) | **47** (12 rounds) |
| Improved cost | 9 / 12 | Local search **40**, simulated annealing **27** |
| Reduction from improvement | 60.9% / 42.9% | Local search **14.9%** vs greedy; SA **32.5%** vs local search; **42.6%** greedy → SA |
| Operational hosts | 38 and 35 / 31 of 43 | Greedy **26 / 43**, local search **33 / 43**, SA **25 / 43**, lower bound **0 / 43** |
| Slides 8–10: "38 of 43 online" | 38 of 43 | **25 of 43** (SA, the recommended solution) |
| Slides 8–10: LS time | 12.6 ms | Local search **2.10 ms**, SA **187.19 ms** (this run; times vary) |
| Slides 8–10: cost 23 → 9 | 23 → 9 | **47 → 40 → 27** |
| Benchmark improvement (slides 8–10: 17–24%; second version: 18.7–47.0%) | as listed | LS vs greedy **3.2–5.6%**; SA vs LS **32.9–43.8%** |
| Benchmark gap to exact (3–6% / 0.0–63.8%) | as listed | SA vs lower bound **0.0–30.3%** (0.0, 0.0, 9.0, 30.3 for 31/43/61/85 hosts) |
| Benchmark "7 to 9 of 10" | 7 to 9 of 10 | Demand met: LS and SA **10/10** at every size; lower-bound cut **10, 10, 8, 6 of 10** |
| Greedy rounds table | old rounds | Section 2 (12 rounds) |
| Report Tables 5–8 (solutions / comparison / benchmark) | old values | Section 4 (comparison) and section 3 (benchmark); one row per size, demand 600 only |

### 6.2 Remove from the report and slides

- Multi-start local search (starting from the exact cut, and "which start won")
- The add move in local search (simulated annealing still uses add / drop / swap)
- `--known-only` and its results
- The "Isolate all sources (baseline)" row
- The two scenarios (`scenario_multistart`, `scenario_service`): the service scenario is now the sample itself
- The three-demand benchmark (600 / 800 / 900): now 600 only
- The old greedy (cost 23 or 21) and improved (cost 9 or 12) results on the old sample

### 6.3 Which results to use in each report section

| Report section | Use |
|---|---|
| Problem Definition | README "Problem formulation" intro; the ransomware story and the suspected-host rule |
| Problem Formulation | README: inputs, decision Q, objective (score), three constraints, outputs |
| Graph Representation | README "Graph model"; the sample is 43 vertices and 61 edges, with vertex weights = isolation cost and edge weights = capacity (section 1, header of the output) |
| Graph Theory Concepts Used | The four concepts at the top of the console output (section 1) and in the README table |
| Objective and Constraints | Score = cost + 1 per Mbps shortfall; containment hard, service soft, critical assets never quarantined |
| Proposed Algorithm / Approach | README "Methods"; greedy rounds, local search moves and SA parameters (section 2) |
| Program Implementation | Code structure and functions in `ransomware_containment.py`; CLI commands from the README; the web demo |
| Results | Section 1 (console output) and section 2 (steps) |
| Comparison of Solutions | Section 4 table: initial vs improved vs lower bound |
| Analysis | Section 3 benchmark reading (quality, constraint satisfaction, run times) and section 4 percentages |
| Limitations | Section 5: LS weak alone; SA slow and seed-dependent; lower bound ignores service; optimality only checked separately; demand is a soft penalty |
| Conclusion | Summary at the end of section 1: greedy 47 → LS 40 → SA 27; the exact min cut (20) breaks the service constraint, so the heuristics are needed |
