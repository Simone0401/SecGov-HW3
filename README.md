# HW3 · ACME Retail threat model

Argento Simone and Capitani Christian worked together on the analysis. The opening section of the [report](output/HW3_ACME_Retail.pdf) gives the responsibilities for each task.

## Submission layout

- [output/](output/) contains the single submission PDF and the results for each task.
- [script/](script/) contains LOADER, STRIDE, MAPPER, AG and MITIGATE.
- [test/](test/) contains the sanity tests.
- This README explains how to open the results and reproduce the project.

## Read the results

We recommend reading the report in a browser so you can follow its links to the interactive diagrams and tables.

### Open the PDF with working links

1. Download or clone the full repository. Open a terminal in the project folder that contains `network.json` and `output/`.
2. With Python 3 installed, run the following command and leave the terminal open.

   ~~~bash
   python3 -m http.server 8765 --bind 127.0.0.1 --directory output
   ~~~

3. In Firefox or another browser, open [the report at 127.0.0.1:8765](http://127.0.0.1:8765/HW3_ACME_Retail.pdf). Follow the links inside the report to open its diagrams and tables. When you finish, press Ctrl+C in the terminal.

The server runs on your computer and works offline. Firefox disables the relative HTML links when the PDF is opened directly from disk. [Mozilla's issue report](https://bugzilla.mozilla.org/show_bug.cgi?id=1678914)

You can also open the [report PDF](output/HW3_ACME_Retail.pdf) and the [results index](output/index.html) separately from disk. The index opens all interactive views without a server.

| What to inspect | Browser view |
| --- | --- |
| Which rule and port allow a connection | [Firewall reachability](output/task1/Reachability_Matrix.html) · Hover over a cell or focus it with the keyboard. |
| How a threat applies to a DFD element | [Interactive STRIDE DFD](output/task2/STRIDE_DFD.html) · Hover for the assessment and examples. Click to keep the selection open. |
| Why a finding was mapped or a CVE left open | [Attack-library mapping](output/task3/Attack_Library_Review.html) · Search by CVE, host or technique and expand supporting evidence. |
| Which paths qualify for an attacker goal | [Risk graph](output/task4/Attack_Graph_Explorer.html) · Filter by starting condition and goal, then select a path to inspect its metrics. |
| How the two budgets compare | [Mitigation comparison](output/task5/Mitigation_Comparison.html) · Compare the baseline, the portfolios, the critical findings and the sensitivity runs. |
| Which threats still need treatment | [Residual risk](output/task5/Residual_STRIDE.html) · Read the response, responsible role and evidence to check for each threat. |

The Level 0 PNG is an AI-assisted functional draft. The assignment's manual export is pending.

## Reproduce the results

The commands below regenerate the diagrams, threat assessments, mappings, goal paths and mitigation comparisons from the project data. They also regenerate the browser views, run the sanity tests and rebuild the PDF. You can run MITIGATE separately to evaluate a different subset of the supplied measures.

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
python -B -m script.review_views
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

If the results are published on GitHub Pages, pass `--results-base` to the table generator before running latexmk. Use the HTTPS directory that contains the published `index.html`. This compiles direct links to the browser views, including when a reader opens the downloaded PDF from disk.

~~~bash
python -B -m script.report_tables --results-base https://simone0401.github.io/SecGov-HW3/output/ "$hw3_report/hw3_results.tex"
~~~

## Inputs and outputs by task

| Task | Inputs and scripts | Supporting files |
| --- | --- | --- |
| 1 · System model | [Network configuration](network.json), [functional DFD design](data/task1/dfd_design.json), [LOADER and renderer](script/task1/) | [Context](output/task1/DFD_Context.png), [Level 0 draft](output/task1/DFD_Level_0.png), [editable Level 0](output/task1/DFD_Level_0.drawio), [Level 1](output/task1/DFD_Level_1.png), [system graph](output/task1/System_Model.json), [Level 1 model](output/task1/DFD_Model.json) and [reachability](output/task1/Reachability_Matrix.html). Tests verify flow direction and balancing across the diagrams. |
| 2 · Elicitation | Level 1 model and [STRIDE](script/task2/) | [Task 2 outputs](output/task2/) |
| 3 · Mapping | [NVD snapshot and scenario review](data/task3/), [MAPPER](script/task3/) and [pinned catalogue notes](README_TASK3.md) | [Task 3 outputs](output/task3/) and [ATT&CK heatmap](output/task3/ATTACK_Tactic_Heatmap.png) |
| 4 · Risk | [Finding conditions and CVSS snapshot](data/task4/), [AG](script/task4/) | [Full graph](output/task4/Full_Control_Graph.png), [goal graph](output/task4/Attack_Graph.png) and [Task 4 outputs](output/task4/) |
| 5 · Mitigations | Risk model, mitigation catalogue in network.json, [residual review](data/task5/) and [MITIGATE](script/task5/) | [Task 5 outputs](output/task5/) |

The course assignment *Threat Modeling, HW3* lists task requirements on slides 6–10 and the submission format on slides 11–12. The report uses the DFD notation and decomposition from *Introduction to Threat Modelling* and the elicitation approach from *STRIDE, Attack Trees and Attack Libraries*. The reachability layout and risk calculation reference *Attack Graphs*, slides 26 and 66–68. The report lists the data sources and software versions.

<details>
<summary>What each CSV contains</summary>

The CSVs are the underlying tables. Use them to verify a row or reuse the data in a spreadsheet.

| File | One row means |
| --- | --- |
| [STRIDE_Matrix.csv](output/task2/STRIDE_Matrix.csv) | One DFD element, its six STRIDE marks and reasons, and the examples in *# Checks*. |
| [STRIDE_Threats.csv](output/task2/STRIDE_Threats.csv) | One plausible threat, including its conditions, evidence and business example. |
| [DFD_Coverage.csv](output/task2/DFD_Coverage.csv) | One element covered by the review, with its description and, for flows, the evidence status. |
| [Attack_Library_Mapping.csv](output/task3/Attack_Library_Mapping.csv) | One host finding and the catalogue decision, including alternatives and sources. |
| [CVE_Coverage.csv](output/task3/CVE_Coverage.csv) | One distinct CVE, its mapped occurrences and any reason it remained open. |
| [ATTACK_Tactics.csv](output/task3/ATTACK_Tactics.csv) | One ATT&CK tactic, with counts and IDs of the distinct techniques behind the heatmap. |
| [Paths.csv](output/task4/Paths.csv) | One qualifying path, its sequence of states and the four risk metrics. |
| [Goal_Risk.csv](output/task4/Goal_Risk.csv) | One scenario and goal, with path count, maximum risk and enumeration time. |
| [Model_Assumptions.csv](output/task4/Model_Assumptions.csv) | One reviewed finding or trust condition, with required access, resulting capability and inclusion decision. |
| [Budget_Comparison.csv](output/task5/Budget_Comparison.csv) | One baseline or budget/algorithm result, including spent amount, measures, risk and surviving paths. |
| [Budget_By_Scenario.csv](output/task5/Budget_By_Scenario.csv) | One portfolio, scenario and goal, with surviving paths and maximum risk. |
| [Critical_Controls.csv](output/task5/Critical_Controls.csv) | One transition or grouped finding, with the number of paths its removal would break. |
| [Single_Mitigation_Effects.csv](output/task5/Single_Mitigation_Effects.csv) | One measure applied on its own, with cost and changes in paths and risk. |
| [Sensitivity.csv](output/task5/Sensitivity.csv) | One changed assumption or goal threshold and the resulting scores and counts. |
| [Search_Time.csv](output/task5/Search_Time.csv) | One budget and the measured greedy and exact search times, with the exact search size. |
| [Residual_STRIDE.csv](output/task5/Residual_STRIDE.csv) | One STRIDE scenario, its residual treatment, owner role and verification evidence. |
| [Flow_Compatibility.csv](output/task5/Flow_Compatibility.csv) | One proposed measure and the legitimate flows or service checks to review before deployment. |

</details>

### Inspect a specific portfolio

~~~bash
python -B -m script.task5.mitigate --portfolio M06 M07 M17
~~~

The default model uses 23 paths to the supplied goal thresholds. Both budgets select M06, M07 and M17 for €8,500 in the current data. Other STRIDE scenarios still need treatment, including F2 order integrity and the backup service gap on F5–F7. The graph models ACME's hypothetical data and policy.
