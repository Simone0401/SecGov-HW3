# HW3 · ACME Retail threat model

Argento Simone is responsible for Tasks 1, 2, 4 and 5 and the final report. Christian Capitani prepared the Task 3 mapping.

- [Report PDF](output/HW3_ACME_Retail.pdf)
- [Firewall reachability matrix](output/task1/Reachability_Matrix.html) · Hover over a cell or use the keyboard to read its allow rules and ports.
- [Interactive STRIDE DFD](output/task2/STRIDE_DFD.html) · Hover over a diagram element to read its STRIDE assessment and checks. Click to keep the panel open. Press Escape to release it.
- [Risk graph explorer](output/task4/Attack_Graph_Explorer.html) · Select a starting condition and goal, then choose a path to inspect its MTAO, likelihood, impact and risk. The graph highlights up to three paths for the current selection.

Open the HTML files in any recent browser after cloning or downloading the repository. They run offline. The Level 0 PNG is an AI-assisted functional draft. The assignment's manual export is pending.

## Reproduce the results

Run from the root of the HW3 checkout, where **network.json** is located. Use Python 3.14, curl for the first catalogue download, and TeX Live with latexmk and pdflatex to rebuild the PDF. The build was verified with Python 3.14.6, Pillow 13.0.0, Matplotlib 3.10.8 and TeX Live 2024.

Create an environment and a catalogue cache. Keep this terminal open for the subsequent steps.

~~~bash
hw3_env=$(mktemp -d)
python3.14 -m venv "$hw3_env"
source "$hw3_env/bin/activate"
python -m pip install Pillow==13.0.0 matplotlib==3.10.8
hw3_catalogues=$(mktemp -d)
~~~

Generate the output in task order.

~~~bash
python -B script/task1/loader.py
python -B script/task1/dfd_level1.py
python -B script/task1/reachability.py

python -B -m script.task2.stride
python -B -m script.task2.stride_view

python -B -m script.task3.mapper --download --catalog-dir "$hw3_catalogues"

python -B -m script.task4.ag
python -B -m script.task4.risk_view

python -B -m script.task5.mitigate
python -B -m unittest discover -s test -v
~~~

MAPPER verifies the SHA-256 digests of the three catalogue files. For an offline run, point **hw3_catalogues** to an existing directory containing the pinned files and omit **--download**. The two NVD snapshots are included in the repository. Tests run without the large catalogues through the committed mapping output and test fixtures.

To rebuild the report from the generated tables and figures, run the following in the same terminal.

~~~bash
hw3_report=$(mktemp -d)
python -B -m script.report_tables "$hw3_report/hw3_results.tex"
TEXINPUTS="$hw3_report:" latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir="$hw3_report" report/hw3.tex
cp "$hw3_report/hw3.pdf" output/HW3_ACME_Retail.pdf
~~~

## Inputs and outputs by task

| Task | Inputs and scripts | Outputs and checks |
| --- | --- | --- |
| 1 · System model | [Network configuration](network.json), [functional DFD design](data/task1/dfd_design.json), [LOADER and renderer](script/task1/) | [Context](output/task1/DFD_Context.png), [Level 0 draft](output/task1/DFD_Level_0.png), [editable Level 0](output/task1/DFD_Level_0.drawio), [Level 1](output/task1/DFD_Level_1.png), [system graph](output/task1/System_Model.json), [Level 1 model](output/task1/DFD_Model.json) and [reachability](output/task1/Reachability_Matrix.html). Tests verify flow direction and balancing across the diagrams. |
| 2 · Elicitation | Level 1 model and [STRIDE](script/task2/) | [Six-category assessment](output/task2/STRIDE_Matrix.csv) with *# Checks* for each X, [threat scenarios](output/task2/STRIDE_Threats.csv), and [coverage](output/task2/DFD_Coverage.csv). The report discusses the five priority scenarios. |
| 3 · Mapping | [NVD snapshot and scenario review](data/task3/), [MAPPER](script/task3/) and [pinned catalogue notes](README_TASK3.md) | [Mapping](output/task3/Attack_Library_Mapping.csv), [mapped and unmapped CVEs](output/task3/CVE_Coverage.csv) and [ATT&CK heatmap](output/task3/ATTACK_Tactic_Heatmap.png). |
| 4 · Risk | [Finding conditions and CVSS snapshot](data/task4/), [AG](script/task4/) | [Full graph](output/task4/Full_Control_Graph.png), [goal graph](output/task4/Attack_Graph.png), [reviewed assumptions](output/task4/Model_Assumptions.csv), [ranked paths](output/task4/Paths.csv) and [counts, timings and scores](output/task4/Goal_Risk.csv). |
| 5 · Mitigations | Risk model, mitigation catalogue in network.json, [residual review](data/task5/) and [MITIGATE](script/task5/) | [Budget comparison](output/task5/Budget_Comparison.csv), [results by scenario](output/task5/Budget_By_Scenario.csv), [critical controls](output/task5/Critical_Controls.csv), [sensitivity](output/task5/Sensitivity.csv), [service continuity](output/task5/Flow_Compatibility.csv) and [residual scenarios](output/task5/Residual_STRIDE.csv). |

The [assignment](3-multi-step-HW.pdf) lists task requirements on slides 6–10 and the submission format on slides 11–12. The report uses the DFD notation and decomposition from the course slides *Introduction to Threat Modelling* and the elicitation approach from *STRIDE, Attack Trees and Attack Libraries*. The reachability layout and risk calculation reference [Attack Graphs](3-multi-step.pdf), slides 26 and 66–68. The report lists data sources and software versions.

### Inspect a specific portfolio

~~~bash
python -B -m script.task5.mitigate --portfolio M06 M07 M17
~~~

The default model uses 23 paths to the supplied goal thresholds. Both budgets select M06, M07 and M17 for €8,500 in the current data. Other STRIDE scenarios still need treatment, including F2 order integrity and the backup service gap on F5–F7. The graph models ACME's hypothetical data and policy.
