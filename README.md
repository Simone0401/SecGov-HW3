# HW3 · ACME Retail threat model

**Argento Simone** · Tasks 1, 2, 4 and 5 and final report

**Christian Capitani** · Task 3

Run the commands below from `Homeworks/H3`. The core analysis uses the Python standard library. The DFD renderer uses Pillow 12.3.0. The heatmap and risk graph use Matplotlib 3.10.8.

| Task | Inputs | Scripts | Outputs |
| --- | --- | --- | --- |
| 1 · System model | [Shared network configuration](network.json) | [script/task1/](script/task1/) | [output/task1/](output/task1/) |
| 2 · STRIDE | [Shared network configuration](network.json) and [Task 1 system model](output/task1/System_Model.json) | [script/task2/](script/task2/) | [output/task2/](output/task2/) |
| 3 · Mapping | [NVD snapshot and scenario review](data/task3/) and three pinned MITRE catalogues | [mapper.py](script/mapper.py) | [output/task3/](output/task3/) |
| 4 · Risk graph | [Network configuration](network.json), [model assumptions and NVD scores](data/task4/) | [script/task4/](script/task4/) | [output/task4/](output/task4/) |
| 5 · Mitigations | [Task 4 assumptions](data/task4/), mitigation inventory in [network.json](network.json), [STRIDE table](output/task2/STRIDE_Threats.csv) and [residual review](data/task5/residual_review.csv) | [script/task5/](script/task5/) | [output/task5/](output/task5/) |

The shared input is kept at the project root. Task 2 checks that the Task 1 graph still matches that input.

## Task 1 · System model

```bash
python3 -m pip install Pillow==12.3.0
python3 script/task1/loader.py
python3 script/task1/dfd_level1.py
python3 script/task1/reachability.py
```

- [Task 1 report](output/task1/Task_1_System_Model.pdf) covers the security goals, assumptions and diagrams.
- [System model](output/task1/System_Model.json) contains the graph of zones, hosts, services and declared flows.
- [Level 0](output/task1/DFD_Level_0.png) and [Level 1](output/task1/DFD_Level_1.png) show the ten declared flows. The editable files are [DFD_Level_0.drawio](output/task1/DFD_Level_0.drawio) and [DFD_Level_1.drawio](output/task1/DFD_Level_1.drawio). The [context diagram](output/task1/DFD_Context.png) shows the three external flows.
- [Reachability matrix](output/task1/Reachability_Matrix.html) opens locally in a browser. Hover over a cell, tap it or select it with the keyboard to read its rules and ports.

The matrix reads ports from `network.firewall_rules`. A blank cell means no explicit allow rule matches. A diagonal 1 represents the host itself. This is a policy model. A permitted port may have no listening service. The Level 1 renderer keeps fixed page coordinates for the supplied hosts and derives flows and firewall markers from the configuration. If new endpoints are added, it reports which ones need coordinates.

## Task 2 · STRIDE

```bash
python3 -m script.task2.stride
python3 -m script.task2.stride_view
```

- [Interactive STRIDE explorer](output/task2/STRIDE_DFD.html) opens offline. Hover over a Level 1 element to see its threats and evidence. Click to pin the selection and press Escape to release it. Dashed arrows show direction. F5–F7 stay still because the destination SSH service is unverified.
- [Threat table](output/task2/STRIDE_Threats.csv) gives a concrete ACME example in the `description` column, with the security property, boundary, evidence and precondition.
- [DFD coverage](output/task2/DFD_Coverage.csv) records the elements reviewed and any gaps that limit the analysis.
- [Task 2 report](output/task2/Task_2_STRIDE.pdf) explains the scope and the five priority threats.

## Task 3 · Mapping to attack libraries

The [Task 3 walkthrough](README_TASK3.md) explains the sources, mapping decisions, coverage and reproduction steps in detail.

Run from the repository root. The mapper uses Python and Matplotlib 3.10.8. The first run uses `curl` to download the versioned MITRE catalogues and verifies their SHA-256 checksums. The example keeps them in a temporary directory for reuse. On later runs, omit `--download` to use the same files offline.

```bash
python3 -m pip install matplotlib==3.10.8
python3 -B script/mapper.py --download --catalog-dir /tmp/acme-hw3-catalogues
python3 -B -m unittest discover -s test -p 'test_task3.py' -v
```

The inputs are ATT&CK Enterprise STIX 2.1 v20.1, CAPEC 3.9, CWE 5.0 and the versioned [NVD API 2.0 weakness snapshot](data/task3/nvd_weaknesses.json), retrieved on 11 December 2026. The [scenario review](data/task3/mapping_review.json) supplies the evidence and reasons for adopting or leaving open a mapping. The CSV keeps catalogue candidates alongside the reviewed decisions, including the two non-CVE findings. Each tactic counts unique technique IDs once.

| File | Purpose |
| --- | --- |
| [Task 3 report](output/task3/Task_3_Attack_Library_Mapping.pdf) | Sources, coverage, STRIDE rule, unmapped CVEs and interpretation |
| [Attack library mapping](output/task3/Attack_Library_Mapping.csv) | One row per host finding, with evidence, tactics and STRIDE tags |
| [CVE coverage](output/task3/CVE_Coverage.csv) | One row per distinct CVE, with reasons for open mappings |
| [ATT&CK tactic heatmap](output/task3/ATTACK_Tactic_Heatmap.png) and [counts](output/task3/ATTACK_Tactics.csv) | Distinct techniques for CVEs alone and for all findings |

Build the [LaTeX report](report/task3.tex) from the repository root with `latexmk -pdf -outdir=/tmp report/task3.tex` after regenerating the heatmap.


## Task 4 · Attack graph and risk

```bash
python3 -m pip install matplotlib==3.10.8
python3 -B -m script.task4.ag
python3 -B -m script.task4.risk_view
```

[Interactive risk graph](output/task4/Attack_Graph_Explorer.html) opens offline. Filter by scenario and goal, inspect hypotheses in the full model, and select any path for its four risk metrics. The top-three highlight follows the selected filters.

[Goal risk and timing](output/task4/Goal_Risk.csv), [ranked paths](output/task4/Paths.csv), [goal-relevant graph](output/task4/Attack_Graph.png), [full graph](output/task4/Full_Control_Graph.png), [complete graph data](output/task4/Risk_Graph.json) and [assumption review](output/task4/Model_Assumptions.csv). The graph is an offline model of the fictional inventory. Its edges represent conditional control failures.

## Task 5 · Mitigation selection

```bash
python3 -B -m script.task5.mitigate
python3 -B -m script.task5.mitigate --portfolio M06 M07 M17
```

[Budget comparison](output/task5/Budget_Comparison.csv), [search times](output/task5/Search_Time.csv), [critical edges and findings](output/task5/Critical_Controls.csv), [individual mitigation effects](output/task5/Single_Mitigation_Effects.csv), [sensitivity checks](output/task5/Sensitivity.csv) and [residual STRIDE review](output/task5/Residual_STRIDE.csv).

## Final report and checks

The [submission PDF](output/HW3_ACME_Retail.pdf) contains all five tasks. Rebuild it after generating the figures. From the repository root:

```bash
report_dir=$(mktemp -d)
latexmk -pdf -outdir="$report_dir" report/hw3.tex
cp "$report_dir/hw3.pdf" output/HW3_ACME_Retail.pdf
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s test -v
```
