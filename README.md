# HW3 · Task 1 — ACME Retail system model

**Argento Simone** · Individual submission

Run the following commands from `Homeworks/H3`. The loader, matrix and checks use the Python standard library. The DFD renderer uses Pillow 12.3.0.

```bash
python3 -m pip install Pillow==12.3.0
python3 script/loader.py
python3 script/dfd_level1.py
python3 script/reachability.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s test -v
```

| File | Purpose |
| --- | --- |
| [Task 1 report](output/Task_1_System_Model.pdf) | Security goals, model decisions, assumptions and diagrams |
| [System model](output/System_Model.json) | Graph of zone membership, host services and declared data flows |
| [Level 0](output/DFD_Level_0.png) | Overview of the ten declared flows. The drawing is editable in diagrams.net via [DFD_Level_0.drawio](output/DFD_Level_0.drawio). |
| [Level 1](output/DFD_Level_1.png) | Generated view with logical firewall markers. Editable in [DFD_Level_1.drawio](output/DFD_Level_1.drawio). |
| [Context diagram](output/DFD_Context.png) | Optional view of the three flows that enter ACME from the Internet |
| [Reachability matrix](output/Reachability_Matrix.html) | Open locally in a browser. Hover over a cell, tap it or select it with the keyboard to read its rules and ports. |

The matrix uses the directional policy in `network.firewall_rules`. Port numbers come from each rule’s `ports` field. A blank cell means no explicit allow rule matches. A diagonal 1 represents the host itself. This is a policy model. A permitted port may have no listening service.

The supplied `network.json` is the input in all three commands. The renderer uses fixed page coordinates for the supplied hosts and computes the flows and firewall markers from the input. If new flow endpoints are added, the renderer reports which ones need page coordinates. The editable L0 is a separate file and the generation commands leave it in place.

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
