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
