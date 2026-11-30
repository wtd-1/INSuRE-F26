"""The campaign notebook written by summarize.py: analysis/explore-<campaign>.ipynb.

One notebook per campaign, with the campaign's name filled in, and no outputs:
it is run by whoever opens it (Python 3 with pandas and ipykernel, plus
ipywidgets for the interactive browser). Its sections follow the paper
(Rasoamanana, Levillain, Debar, ESORICS 2022); the logic is in tlsanalysis.py,
which summarize.py copies next to it. It reads the tables from analysis/ and
the state machines and graphs from the campaign's data zip in archive/ (or
data/ when it is unzipped), so after unzipping the analysis zip nothing else
is needed.

Standard library only (writes the .ipynb JSON directly). The output only
depends on the campaign name, so an unchanged campaign keeps an unchanged
analysis zip.
"""

import json

CAMPAIGN_PLACEHOLDER = "__CAMPAIGN__"


def notebook_name(campaign):
    return f"explore-{campaign}.ipynb"


CELLS = []


def _md(text):
    CELLS.append(("markdown", text.strip("\n")))


def _code(text):
    CELLS.append(("code", text.strip("\n")))


_md(r"""
# __CAMPAIGN__: analysis against the paper

Campaign `__CAMPAIGN__`, checked the way Rasoamanana, Levillain and Debar analyse their results in *Towards a
Systematic and Automatic Use of State Machine Inference to Uncover Security Flaws and Fingerprint TLS Stacks*
(ESORICS 2022). Written by `summarize-results.sh` as `results/__CAMPAIGN__/analysis/explore-__CAMPAIGN__.ipynb`,
next to its helper module `tlsanalysis.py`.

| Section | Paper | What it gives you |
|---|---|---|
| 1. Health check | | runs whose results can't be trusted, and why |
| 2. Paper checklist | E1–E10 | each result of the paper: reproduced or not, per learner |
| 3. RFC-deviation triage | §6 | runs ranked by suspicious transitions |
| 4. Authentication bypasses | §7.1 | bypass paths, with commands to replay them |
| 5. Loops | §7.2, Table 2 | loop messages, with replay commands |
| 6. Unsolicited client authentication | §7.3 | servers accepting client certificates they never asked for |
| 7. Bleichenbacher oracles | App. B.3 | where malformed key exchanges are told apart |
| 8. Evolution across versions | App. B.2 | where behaviour changes, and what changed |
| 9. Fingerprinting | §8, Table 3 | classes as version ranges, fingerprints, identification |
| 10. L\* vs L# | | cost ratios, and where the learners disagree |
| 11. Graphs | | the state machines, filtered |

**To open it from a clone:** `cd results/__CAMPAIGN__ && unzip archive/__CAMPAIGN__-analysis.zip`, then open
`analysis/explore-__CAMPAIGN__.ipynb`. The state machines and graphs are read straight from the data zip in
`archive/` (else from `data/`), so `data/` doesn't need unzipping, and there's no Docker.

**Requirements:** Python 3 with `pip install pandas ipykernel`, and `ipywidgets` for the browser in section 11
(`jinja2` adds colour to the verdict tables). In VS Code, pick a Python kernel and *Run All*; elsewhere,
`jupyter lab`.

**`summarize-results.sh` rewrites this notebook and `tlsanalysis.py`** each time it analyses the campaign. Keep
your own cells in another notebook, and restart the kernel after a re-analysis. Every finding here is a candidate
for confirmation, as in §6.3 of the paper: replay it.
""")

_code(r'''
import sys
from pathlib import Path

NAME = "__CAMPAIGN__"
here = Path.cwd()
for folder in [here, here / "analysis"] + [d / "results" / NAME / "analysis" for d in (here, *here.parents)]:
    if (folder / "tlsanalysis.py").exists():
        sys.path.insert(0, str(folder))
        break

import pandas as pd
from IPython.display import Markdown, display
from tlsanalysis import *  # noqa: F401,F403  (Campaign, checklist, diff_runs, show, ...)

pd.set_option("display.max_rows", 300)
pd.set_option("display.max_colwidth", 120)

c = Campaign(find_campaign(NAME), NAME)
runs = c.runs
print(f"{c.name}: {len(runs)} runs, {runs['ok'].sum()} usable, {runs['flagged'].sum()} with findings")
runs.pivot_table(index="group", columns="status", values="name", aggfunc="count", fill_value=0)
''')

_md(r"""
## 1. Health check

Before reading any result: runs that failed, timed out or never built, and runs whose state machine says nothing
about the stack (`sut_problem`, e.g. *no connection*: the SUT never talked to the learner, so the 1-state machine
is the harness failing). Those runs are left out of every verdict below.
""")

_code(r'''
health(c)
''')

_md(r"""
## 2. Paper checklist

Each result of the paper (`experiments/paper-findings.tsv`, docs section 5) and what this campaign shows, per
learner: **✔** reproduced, **✘** not reproduced, **⚠** the run failed or is unusable, **–** not in this campaign,
**ℹ** no clear-cut expectation (read *observed*). The expectations are `EXPECTATIONS` in `tlsanalysis.py`.
""")

_code(r'''
styled(checklist(c))
''')

_md(r"""
**E10, Table 3:** a paper class is reproduced when its versions form one class here, with the paper's number of
states. **E1/E2, §5:** run times next to the paper's (1,400 inferences, 30 in parallel, on a 16-core EPYC).
""")

_code(r'''
display(styled(table3_check(c)))
paper_timing(c)
''')

_md(r"""
## 3. RFC-deviation triage (§6)

The paper colours the happy paths **green**, the expected errors leading to the sink **grey**, and treats every
other transition as a deviation from the RFCs that deserves a look. Here, `n_flagged` counts the transitions the
security checks flagged (red/orange) and `n_unexpected` the ones left uncoloured: neither happy path nor expected
error, and not flagged either. Runs with the most of both first.
""")

_code(r'''
top = triage(c, top=20)
top
''')

_code(r'''
# The deviations of one run (here the first of the triage), with full message names
if len(top):
    display(Markdown(f"`{top.iloc[0]['name']}`"))
    display(deviations(c, top.iloc[0]["name"]))
''')

_md(r"""
## 4. Authentication bypasses (§7.1, E3–E5)

Runs flagged *Possible authentication bypass*, by family and version. For one run, `flagged_paths` gives each red
transition, the shortest message sequence reaching it, the answers along the way, and the `infer-*.sh` command
that replays it: the paper's confirmation step (§6.3). An attack is confirmed when the stack sends application
data without the authentication secret.
""")

_code(r'''
found = bypasses(c)
found
''')

_code(r'''
if len(found):
    name = found.iloc[0]["name"]
    display(Markdown(f"`{name}`"))
    paths = flagged_paths(c, name)
    display(paths[paths["colour"] == "red"])
''')

_md(r"""
**E5:** OpenSSL's `s_client` against curl+OpenSSL, same version. In the paper, `s_client` only warns about bad
certificates, so its "bypasses" are false positives, and they disappear with curl.
""")

_code(r'''
s_client_vs_curl(c)
''')

_md(r"""
## 5. Loops (§7.2, Table 2, E6)

Loops before encryption let an attacker keep a connection open (denial of service) or stall a handshake. `loop on`
is the looping message, read from the orange transitions. To confirm one, replay its message many times (below) and
check the connection stays open; the paper also kept connections open for hours at one message per minute.
Known false positive: wolfSSL TLS 1.2 servers' NoRenegotiation loop, which closes after 4 warnings.
""")

_code(r'''
loop_runs = loops(c)
loop_runs
''')

_code(r'''
if len(loop_runs):
    paths = flagged_paths(c, loop_runs.iloc[0]["name"], repeat=6)
    display(paths[paths["colour"] == "orange"])
''')

_md(r"""
## 6. Unsolicited client authentication (§7.3, E7)

Servers that never asked for a client certificate, but accept a `Certificate` / `CertificateVerify` without an
alert and can still exchange application data afterwards. pylstar-tls's own checks don't flag this.
""")

_code(r'''
unsolicited(c)
''')

_md(r"""
## 7. Bleichenbacher padding oracles (App. B.3, E9)

`bb-oracle` runs: a vulnerable server answers a well-formed `ClientKeyExchange` (`TLS12CKE_ok`) differently from
malformed ones (or moves to a different state), which gives an attacker an oracle.
""")

_code(r'''
bb_oracles(c)
''')

_md(r"""
## 8. Evolution across versions (App. B.2, E8)

The paper studies how state machines evolve across revisions. `change_points` lists the versions where a family's
state machine changes; `timeline` shows a family in version order; `diff_runs` / `diff_versions` give the
shortest message sequences on which two runs answer differently. Differences where one accepts and the other
refuses come first, and `focus=` keeps sequences containing a given message. For example, EarlyCCS:
`diff_versions(c, "openssl", "1.0.0l", "1.0.0m", "server TLS 1.0 tls10", focus="ChangeCipherSpec")`.
""")

_code(r'''
points = change_points(c)
points
''')

_code(r'''
# What changed at the first change point, compared with the version before it
if len(points):
    after = points.iloc[0]["name"]
    before = previous_version(c, after)
    display(Markdown(f"`{before}` → `{after}`"))
    display(diff_runs(c, before, after, limit=5))
''')

_code(r'''
# One family's timeline (change the family and group)
if len(points):
    display(timeline(c, family=points.iloc[0]["family"], group=points.iloc[0]["group"]))
''')

_md(r"""
## 9. Fingerprinting (§8, Table 3, E10)

State machines differ between stacks, mostly in error handling, so a few message sequences tell them apart. Below:
the classes of identical state machines as version ranges per family (Table 3), each class's answers to the
distinguishing sequences (`distinguishers-*.txt`, written by the analysis), and `identify()`, which matches an
unknown stack's answers to the classes. The paper separates 13 TLS 1.3 server classes with 8 sequences. Change
`group` for other scenarios.
""")

_code(r'''
group = "server TLS 1.3 tls13"
classes_table = table3(c, group)
print(f"{classes_table['class'].nunique()} classes in {group} (paper: 13, of which 11 can be built here)")
classes_table
''')

_code(r'''
matrix, sequences = fingerprint_matrix(c, group)
print(f"{len(sequences)} distinguishing sequences (paper: 8)")
display(sequences)
matrix
''')

_code(r'''
# identify(): answers observed from an unknown server, by sequence number. Here, class 1's own answers.
if len(matrix):
    observed = {i: matrix.iloc[0][f"seq {i}"] for i in range(1, len(sequences) + 1)}
    display(identify(c, observed, group))
''')

_md(r"""
## 10. L\* vs L#

Per group: how many experiments ran with both learners, how many learned the same machine, and the median L#/L\*
cost ratios (below 1: L# cheaper) for queries, learning, equivalence checking and in total. Then the pairs where
both converged on different machines, with the first sequence they disagree on. The learner with fewer states
usually stopped on an incomplete hypothesis (see Table 3 in section 2).
""")

_code(r'''
lstar_lsharp(c)
''')

_code(r'''
disagreements(c, limit=20)
''')

_code(r'''
# Learning vs equivalence-checking time per learner (analysis/timing.csv)
c.table("timing.csv").pivot(index="metric", columns="inferer", values=["median", "mean", "p10", "p90", "count"])
''')

_md(r"""
## 11. Graphs

The graphs drawn by `summarize-results.sh` (pylstar-tls's `automaton2dot.py`): green is the expected handshake,
grey expected errors, red / orange paths flagged by the security checks. `freak` graphs have no colours (no rules
for that scenario). `select()` picks runs, `show()` draws them:

- `select(c, group=..., family=..., stack=..., learner="L*" or "L#", flagged=True, status="ok")`, every filter optional;
- `show(c, runs, limit=10)`;
- `show_run(c, "part of a run name")`.
""")

_code(r'''
flagged_runs = select(c, flagged=True, learner="L*")
show(c, flagged_runs[flagged_runs["colour_rules"].astype(str) != "False"], limit=4)
''')

_code(r'''
try:
    import ipywidgets as w
except ImportError:
    w = None
    print("pip install ipywidgets (then restart the kernel) for this browser; select() and show() work without it.")

if w is not None:
    group_box = w.Dropdown(options=["(all)"] + sorted(runs["group"].unique()), description="group")
    stack_box = w.Text(placeholder="part of the stack name", description="stack")
    learner_box = w.ToggleButtons(options=["both", "L*", "L#"])
    flagged_box = w.Checkbox(description="findings only")
    limit_box = w.IntSlider(value=6, min=1, max=50, description="max graphs")
    out = w.Output()

    def update(_=None):
        chosen = select(c, group=None if group_box.value == "(all)" else group_box.value, stack=stack_box.value,
                        learner=None if learner_box.value == "both" else learner_box.value,
                        flagged=True if flagged_box.value else None)
        with out:
            out.clear_output(wait=True)
            print(f"{len(chosen)} runs")
            show(c, chosen, limit=limit_box.value)

    for widget in (group_box, stack_box, learner_box, flagged_box, limit_box):
        widget.observe(update, "value")
    display(w.VBox([w.HBox([group_box, stack_box]), w.HBox([learner_box, flagged_box, limit_box]), out]))
    update()
''')


def build(campaign):
    """The notebook for one campaign, as a JSON-ready dict."""
    cells = []
    for index, (kind, text) in enumerate(CELLS):
        source = text.replace(CAMPAIGN_PLACEHOLDER, campaign).splitlines(keepends=True)
        cell = {"cell_type": kind, "id": f"cell-{index:02d}", "metadata": {}, "source": source}
        if kind == "code":
            cell.update(execution_count=None, outputs=[])
        cells.append(cell)
    return {
        "cells": cells,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }


def write_notebook(path, campaign):
    with open(path, "w", encoding="utf-8", newline="\n") as fd:
        json.dump(build(campaign), fd, indent=1, ensure_ascii=False)
        fd.write("\n")
