"""Paper-style analysis of a campaign's results, for the campaign notebook.

Rasoamanana, Levillain, Debar, "Towards a Systematic and Automatic Use of State
Machine Inference to Uncover Security Flaws and Fingerprint TLS Stacks"
(ESORICS 2022). summarize.py copies this file next to each campaign's notebook,
results/<campaign>/analysis/tlsanalysis.py, so it travels in the analysis zip.

Two layers:

- a standard-library core: parsing final.automaton and final.dot, simulating
  and comparing state machines, the colours of the graphs (section 6 of the
  paper), sink / loop / unsolicited client authentication / Bleichenbacher
  checks, version sorting, replay commands. summarize.py imports it inside
  the analysis image, which has no pandas;
- notebook helpers (pandas, IPython): the campaign reader, the paper
  checklist (EXPECTATIONS, TABLE3), triage, drill-down, version timelines,
  diffs, Table 3, fingerprints, L* vs L#, graphs.
"""

import contextlib
import io
import json
import re
import zipfile
from collections import deque
from pathlib import Path

try:
    import pandas as pd
except ImportError:  # the analysis image: only the standard-library core is used there
    pd = None

LSTAR, LSHARP = "pylstar-tls", "pylstar-tls-lsharp"
LABEL = {LSTAR: "L*", LSHARP: "L#"}
SCRIPT = {"server": "infer-server.sh", "srv-auth": "infer-srv-auth.sh", "client": "infer-client.sh"}


# ===========================================================================
# Standard-library core
# ===========================================================================

def automaton2dot_key(kind, scenario):
    """Scenario name used by pylstar-tls's automaton2dot.py (as in summarize.py)."""
    if kind == "client":
        return f"client.{scenario}"
    if kind == "srv-auth" and scenario in ("tls10", "tls11", "tls12", "tls13"):
        return f"server.{scenario}-auth"
    return f"server.{scenario}"


def is_error(output):
    """An answer that ends or refuses the handshake."""
    return any(token.startswith(("FatalAlert", "EOF", "NO_CONNECTION")) for token in output.split("+"))


class Automaton:
    """A Mealy machine read from a final.automaton file.

    Line 1 is the input alphabet; then one transition per line:
    from_state, to_state, input, output. State 0 is a fresh connection.
    """

    def __init__(self, text):
        lines = [line for line in text.splitlines() if line.strip()]
        self.alphabet = lines[0].split()
        self.delta = {}  # (state, input) -> (next state, output)
        for line in lines[1:]:
            src, dst, inp, out = (part.strip() for part in line.split(",", 3))
            self.delta[(int(src), inp)] = (int(dst), out)
        self.states = sorted({s for s, _ in self.delta} | {d for d, _ in self.delta.values()})

    def step(self, state, inp):
        return self.delta.get((state, inp), (state, "?"))

    def run(self, inputs, state=0):
        """Outputs for a sequence of inputs, from state 0."""
        outputs = []
        for inp in inputs:
            state, out = self.step(state, inp)
            outputs.append(out)
        return outputs

    def transitions(self):
        return [(s, i, d, o) for (s, i), (d, o) in sorted(self.delta.items())]

    @property
    def sinks(self):
        """States whose every transition loops back to themselves."""
        result = []
        for state in self.states:
            outgoing = [self.delta[(state, i)] for i in self.alphabet if (state, i) in self.delta]
            if outgoing and all(dst == state for dst, _ in outgoing):
                result.append(state)
        return result

    def shortest_paths(self, start=0):
        """Shortest input sequence reaching each state (alphabet order breaks ties)."""
        paths, queue = {start: []}, deque([start])
        while queue:
            state = queue.popleft()
            for inp in self.alphabet:
                dst, _ = self.step(state, inp)
                if dst not in paths:
                    paths[dst] = paths[state] + [inp]
                    queue.append(dst)
        return paths

    def reaches_output(self, state, pattern):
        """Whether some output matching pattern (regex) can still be produced from state."""
        seen, queue = {state}, deque([state])
        while queue:
            current = queue.popleft()
            for inp in self.alphabet:
                dst, out = self.step(current, inp)
                if re.search(pattern, out):
                    return True
                if dst not in seen:
                    seen.add(dst)
                    queue.append(dst)
        return False


def diff(a, b, limit=10, focus=None):
    """Shortest input sequences on which automata a and b answer differently.

    Breadth-first search over pairs of states from (0, 0), on the inputs both
    machines know. Returns up to limit dicts: inputs, output_a, output_b.
    Empty when they behave identically. With focus (a part of an input name,
    e.g. "ChangeCipherSpec"), only differences whose sequence contains such an
    input are kept: the search then goes on past other differences, which are
    often just a different alert.
    """
    alphabet = [i for i in a.alphabet if i in set(b.alphabet)]
    found, seen, queue = [], {(0, 0)}, deque([((0, 0), [])])
    while queue and len(found) < limit:
        (sa, sb), path = queue.popleft()
        for inp in alphabet:
            da, oa = a.step(sa, inp)
            db, ob = b.step(sb, inp)
            sequence = path + [inp]
            if oa != ob and (not focus or any(focus in i for i in sequence)):
                found.append({"inputs": sequence, "output_a": oa, "output_b": ob})
                if len(found) >= limit:
                    break
            elif (oa == ob or focus) and (da, db) not in seen:
                seen.add((da, db))
                queue.append(((da, db), sequence))
    return found


def rank_differences(found):
    """Most telling differences first: one machine accepts what the other refuses, then the shortest."""
    return sorted(found, key=lambda d: (is_error(d["output_a"]) == is_error(d["output_b"]), len(d["inputs"])))


EDGE_RE = re.compile(r'^\s*"(\d+)"\s*->\s*"(\d+)"\s*\[(.*)\]\s*;?\s*$')
ATTR_RE = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def parse_dot(text):
    """Edges of an automaton2dot graph: src, dst, inputs (abbreviated, or ["*"]), output, colour."""
    edges = []
    for line in text.splitlines():
        match = EDGE_RE.match(line)
        if not match:
            continue
        attrs = dict(ATTR_RE.findall(match.group(3)))
        colour = attrs.get("color", "").replace("gray", "grey")
        for label in attrs.get("label", "").split("\\n"):
            inputs, _, output = label.partition(" / ")
            edges.append({"src": int(match.group(1)), "dst": int(match.group(2)), "inputs": inputs.strip(),
                          "output": output.strip(), "colour": colour})
    return edges


def colour_transitions(automaton, dot_text, vocabulary):
    """Each transition of the automaton with the colour automaton2dot gave it.

    vocabulary: {"inputs": {full: abbreviation}, "outputs": {...}} for the
    scenario. colour: green (happy path), grey (expected error), red / orange
    (flagged by the security checks), "" (neither: an unexpected transition,
    section 6 of the paper), or "hidden" (not drawn).
    """
    abbreviate = (vocabulary or {}).get("inputs", {})
    by_pair = {}
    for edge in parse_dot(dot_text):
        by_pair.setdefault((edge["src"], edge["dst"]), []).append(edge)
    result = []
    for src, inp, dst, out in automaton.transitions():
        short = abbreviate.get(inp, inp)
        candidates = by_pair.get((src, dst), [])
        edge = next((e for e in candidates if f"-{short}-" in f"-{e['inputs']}-"), None) \
            or next((e for e in candidates if e["inputs"] == "*"), None) \
            or (candidates[0] if len(candidates) == 1 else None)
        result.append({"src": src, "input": inp, "dst": dst, "output": out, "short": short,
                       "colour": edge["colour"] if edge else "hidden"})
    return result


def colour_counts(coloured):
    counts = {"n_transitions": len(coloured), "n_happy": 0, "n_error": 0, "n_flagged": 0, "n_unexpected": 0}
    for t in coloured:
        key = {"green": "n_happy", "grey": "n_error", "red": "n_flagged", "orange": "n_flagged",
               "": "n_unexpected"}.get(t["colour"])
        if key:
            counts[key] += 1
    return counts


def sut_problem(automaton):
    """Why a learned machine says nothing about the stack, or "" (e.g. the SUT never connected)."""
    outputs = {out for _, _, _, out in automaton.transitions()}
    if outputs and all("NO_CONNECTION" in out for out in outputs):
        return "no connection"
    if len(automaton.states) == 1 and outputs <= {"EOF", "No RSP"}:
        return "no handshake"
    return ""


CLIENT_AUTH_INPUT = re.compile(r"(Certificate_valid|Certificate_untrusted|EmptyCertificate|CertificateVerify)$")


def unsolicited_client_auth(automaton):
    """Transitions where a server that did not ask for client authentication accepts it (section 7.3).

    A client Certificate / CertificateVerify sent after ClientHello (not from
    state 0, not from a sink) that is not refused (no fatal alert, EOF or
    warning such as no_renegotiation), after which application data can still
    be exchanged.
    """
    sinks = set(automaton.sinks)
    found = []
    for src, inp, dst, out in automaton.transitions():
        refused = is_error(out) or any(token.startswith("Warning") for token in out.split("+"))
        if src == 0 or src in sinks or dst in sinks or not CLIENT_AUTH_INPUT.search(inp) or refused:
            continue
        if automaton.reaches_output(dst, r"ApplicationData"):
            found.append({"src": src, "input": inp, "dst": dst, "output": out})
    return found


def bb_oracle_states(automaton):
    """States where a well-formed and a malformed ClientKeyExchange are told apart (App. B.3).

    The learned machine is minimal, so a different next state is a different
    behaviour, just like a different answer.
    """
    sinks = set(automaton.sinks)
    malformed = [i for i in automaton.alphabet if i.startswith("TLS12CKE_") and i != "TLS12CKE_ok"]
    found = []
    for state in automaton.states:
        if state in sinks or (state, "TLS12CKE_ok") not in automaton.delta:
            continue
        ok_dst, ok_out = automaton.step(state, "TLS12CKE_ok")
        for inp in malformed:
            dst, out = automaton.step(state, inp)
            if (dst, out) != (ok_dst, ok_out):
                found.append({"state": state, "malformed": inp, "ok": f"{ok_out} -> {ok_dst}",
                              "answer": f"{out} -> {dst}"})
    return found


def split_stack(stack):
    """'wolfssl_v4.4.0-stable' -> ('wolfssl', 'v4.4.0-stable')."""
    family, _, tag = stack.partition("_")
    return family, tag


def _version_tokens(tag):
    """Digit groups (as strings, zero padding kept) and short letter suffixes of a version tag."""
    tokens, seen_digit = [], False
    for token in re.findall(r"\d+|[A-Za-z]+", tag):
        if token.isdigit():
            tokens.append(token)
            seen_digit = True
        elif seen_digit and len(token) <= 2:  # letter suffixes: 1.0.2u, 0.9.8za, 3.0.0p1
            tokens.append(token.lower())
    return tokens


def version_key(tag):
    """Sort key for a version tag: OpenSSL_0_9_8za < OpenSSL_0_9_8zb < OpenSSL_1_0_0a, v4.4.0 < v4.10.0."""
    return tuple((0, int(t), "") if t.isdigit() else (1, 0, t) for t in _version_tokens(tag))


def version_label(tag):
    """'OpenSSL_1_0_2u' -> '1.0.2u', 'NSS_3_39_RTM' -> '3.39', 'v4.4.0-stable' -> '4.4.0'."""
    label, previous = "", None
    for token in _version_tokens(tag):
        if token.isdigit() and previous is not None and previous.isdigit():
            label += "."
        label += token
        previous = token
    return label or tag


def replay_command(kind, stack, tls_version, scenario, inputs, extra_args=""):
    """The infer-*.sh command that replays a sequence of inputs (docs, section 5)."""
    image = "tls-test-bed/" + stack.replace("_", ":", 1)
    options = re.sub(r"(^|\s)(-E|--eq-method)\s+\S+", " ", extra_args or "").split()
    return " ".join([f"./{SCRIPT.get(kind, 'infer-server.sh')}", image, tls_version, scenario] + options
                    + list(inputs))


# ===========================================================================
# Notebook helpers (pandas)
# ===========================================================================

def _need_pandas():
    if pd is None:
        raise ImportError("this needs pandas: pip install pandas")


def find_campaign(name):
    """results/<name>/: this notebook's parent folder, or results/<name> above the working directory."""
    here = Path.cwd()
    for folder in [here.parent, here] + [d / "results" / name for d in (here, *here.parents)]:
        if folder.name == name and any((folder / sub).is_dir() for sub in ("archive", "analysis", "data")):
            return folder
    raise FileNotFoundError(f"results/{name} not found from {here}: open the notebook from results/{name}/analysis/")


class Campaign:
    """A campaign, read from archive/<name>-{analysis,data}.zip, else from analysis/ and data/.

    Zips are opened for each read and closed straight away (an open file can't
    be replaced on Windows, and summarize-results.sh rewrites them), except
    inside `with c.batch():`, which keeps them open for one cell.
    """

    def __init__(self, path, name):
        _need_pandas()
        self.name, self.path = name, Path(path)
        self._names, self._open, self._runs, self._vocabulary, self._cache = {}, {}, None, None, {}

    # --- reading -----------------------------------------------------------
    def _zip(self, part):
        path = self.path / "archive" / f"{self.name}-{part}.zip"
        return path if path.exists() else None

    def _zip_names(self, part):
        path = self._zip(part)
        key = (part, path.stat().st_mtime)
        if key not in self._names:
            with zipfile.ZipFile(path) as archive:
                self._names[key] = set(archive.namelist())
        return self._names[key]

    @contextlib.contextmanager
    def batch(self):
        """Keep the zips open while reading many runs: `with c.batch(): ...`."""
        opened = {part: zipfile.ZipFile(self._zip(part)) for part in ("analysis", "data") if self._zip(part)}
        self._open.update(opened)
        try:
            yield self
        finally:
            for part, archive in opened.items():
                archive.close()
                self._open.pop(part, None)

    def read(self, member):
        """Bytes of analysis/... or data/... (as stored in the zips), or None."""
        part = member.split("/", 1)[0]
        path = self._zip(part)
        if path is not None:
            if member not in self._zip_names(part):
                return None
            if part in self._open:
                return self._open[part].read(member)
            with zipfile.ZipFile(path) as archive:
                return archive.read(member)
        path = self.path / member
        return path.read_bytes() if path.exists() else None

    def members(self, pattern):
        """Names of analysis/... or data/... entries matching a regular expression."""
        part = pattern.split("/", 1)[0]
        if self._zip(part) is not None:
            names = self._zip_names(part)
        else:
            names = [p.relative_to(self.path).as_posix() for p in (self.path / part).rglob("*") if p.is_file()]
        return sorted(n for n in names if re.fullmatch(pattern, n))

    def text(self, member):
        data = self.read(member)
        return None if data is None else data.decode("utf-8", errors="replace")

    def table(self, filename):
        """A CSV of analysis/ as a DataFrame."""
        data = self.read(f"analysis/{filename}")
        if data is None:
            raise FileNotFoundError(f"analysis/{filename} is in neither the analysis zip nor analysis/: "
                                    f"run ./summarize-results.sh results/{self.name}")
        return pd.read_csv(io.BytesIO(data), dtype={"tls_version": str, "repeat": str}, keep_default_na=False)

    @property
    def vocabulary(self):
        if self._vocabulary is None:
            text = self.text("analysis/vocabulary.json")
            self._vocabulary = json.loads(text) if text else {}
        return self._vocabulary

    # --- runs --------------------------------------------------------------
    @property
    def runs(self):
        """analysis/runs.csv, plus: group, learner, flagged, family, version, class."""
        if self._runs is None:
            runs = self.table("runs.csv")
            for column, default in (("sut_problem", ""), ("colour_rules", ""), ("unsolicited_client_auth", "")):
                if column not in runs:
                    runs[column] = default  # campaign analysed before these columns existed
            runs["name"] = runs["name"].str.replace("\\", "/", regex=False)
            runs["group"] = runs["kind"] + " TLS " + runs["tls_version"] + " " + runs["scenario"]
            runs["learner"] = runs["inferer"].map(LABEL).fillna(runs["inferer"])
            runs["family"] = runs["stack"].map(lambda s: split_stack(s)[0])
            runs["version"] = runs["stack"].map(lambda s: version_label(split_stack(s)[1]))
            runs["ok"] = (runs["converged"].astype(str) == "True") & (runs["sut_problem"] == "")
            runs["flagged"] = runs["ok"] & ((runs["security_results"] != "") | (runs["working"].astype(str) == "False"))
            for column in ("states", "rounds", "n_transitions", "n_happy", "n_error", "n_flagged", "n_unexpected"):
                if column in runs:
                    runs[column] = pd.to_numeric(runs[column], errors="coerce").astype("Int64")
            for column in ("total_time_s", "learning_time_s", "equivalence_time_s", "wall_s",
                           "n_submitted_queries", "n_submitted_letters"):
                if column in runs:
                    runs[column] = pd.to_numeric(runs[column], errors="coerce")
            runs["class"] = pd.NA
            converged = runs[runs["converged"].astype(str) == "True"]
            for _, members in converged.groupby(["kind", "tls_version", "scenario"]):
                first_stack = members.groupby("model_hash")["stack"].min().sort_values()
                number = {h: i for i, h in enumerate(first_stack.index, 1)}
                runs.loc[members.index, "class"] = members["model_hash"].map(number)
            self._runs = runs
        return self._runs

    def run(self, name):
        """The runs.csv row of a run (its name, or a unique part of it)."""
        runs = self.runs
        match = runs[runs["name"] == name]
        if match.empty:
            match = runs[runs["name"].str.contains(name, regex=False)]
        if len(match) != 1:
            raise KeyError(f"{len(match)} runs match {name!r}")
        return match.iloc[0]

    def load(self, name):
        """The run's Automaton (cached)."""
        row = self.run(name)
        key = ("automaton", row["name"])
        if key not in self._cache:
            text = self.text(f"{row['name']}/final.automaton")
            self._cache[key] = Automaton(text) if text else None
        return self._cache[key]

    def coloured(self, name):
        """The run's transitions with their graph colours (see colour_transitions)."""
        row = self.run(name)
        automaton, dot = self.load(row["name"]), self.text(f"{row['name']}/final.dot")
        if automaton is None or dot is None:
            return []
        vocabulary = self.vocabulary.get(automaton2dot_key(row["kind"], row["scenario"]), {})
        return colour_transitions(automaton, dot, vocabulary)

    def find(self, kind, stack, tls_version, scenario):
        runs = self.runs
        return runs[(runs["kind"] == kind) & (runs["stack"] == stack) & (runs["tls_version"] == tls_version)
                    & (runs["scenario"] == scenario)]


def styled(df):
    """Colour verdict cells (needs jinja2; plain table otherwise)."""
    def colour(value):
        text = str(value)
        return ("background-color: #d9f2d9" if text.startswith("✔") else
                "background-color: #f8d0d0" if text.startswith("✘") else
                "background-color: #fde9c8" if text.startswith(("⚠", "≈")) else "")
    try:
        style = df.style
    except (ImportError, AttributeError):  # no jinja2 (pandas raises either, depending on its version)
        return df
    return style.map(colour) if hasattr(style, "map") else style.applymap(colour)


# --- 1. Health check -------------------------------------------------------

def health(c):
    """Runs whose results can't be read as the stack's behaviour, and why."""
    runs = c.runs
    problem = runs["sut_problem"].where(runs["sut_problem"] != "", runs["status"].where(runs["status"] != "ok", ""))
    out = runs.assign(problem=problem)[problem != ""]
    return out[["group", "stack", "learner", "problem", "status", "states", "elapsed_s", "name"]] \
        .sort_values(["problem", "group", "stack"])


# --- 2. Paper checklist ----------------------------------------------------

# One entry per result of the paper (experiments/paper-findings.tsv, docs section 5).
# check: bypass / no bypass / loop / no loop / bb / no bb / states=N / unsolicited /
#        differs:<stack>:<message> (the two versions must answer differently on a sequence
#        containing that message) / info
EXPECTATIONS = [
    ("E1", "server", "openssl_OpenSSL_1_1_1k", "1.2", "tls12", "states=6", "Table 1", "6 states, 77 s with all optimisations"),
    ("E3", "client", "wolfssl_v4.4.0-stable", "1.3", "tls13", "bypass", "CVE-2020-24613", "SH, EE, Cert, Fin (no CV) -> Fin+AppData"),
    ("E3", "client", "wolfssl_v4.5.0-stable", "1.3", "tls13", "bypass", "CVE-2021-3336", "EmptyCert + CV signed by any key -> AppData"),
    ("E3", "client", "wolfssl_v4.6.0-stable", "1.3", "tls13", "bypass", "CVE-2021-3336", "EmptyCert + CV signed by any key -> AppData"),
    ("E3", "client", "wolfssl_v5.1.0-stable", "1.3", "tls13", "bypass", "CVE-2022-25638", "EmptyCert + invalid CV -> AppData"),
    ("E3", "client", "wolfssl_v5.2.0-stable", "1.3", "tls13", "no bypass", "fixed", "no path to AppData without Cert + valid CV"),
    ("E3", "client", "curl-wolfssl_v4.4.0-stable", "1.3", "tls13", "bypass", "CVE-2020-24613", "same bypass through curl"),
    ("E3", "client", "curl-wolfssl_v4.6.0-stable", "1.3", "tls13", "bypass", "CVE-2021-3336", "same bypass through curl"),
    ("E3", "client", "curl-wolfssl_v5.1.0-stable", "1.3", "tls13", "bypass", "CVE-2022-25638", "same bypass through curl"),
    ("E3", "client", "curl-wolfssl_v5.1.1-stable", "1.3", "tls13", "bypass", "CVE-2022-25638", "same bypass through curl"),
    ("E4", "srv-auth", "wolfssl_v4.4.0-stable", "1.3", "tls13", "bypass", "CVE-2022-25640", "CH, [Cert,] Fin without CV accepted"),
    ("E4", "srv-auth", "wolfssl_v5.1.0-stable", "1.3", "tls13", "bypass", "CVE-2022-25640", "CH, [Cert,] Fin without CV accepted"),
    ("E4", "srv-auth", "wolfssl_v5.2.0-stable", "1.3", "tls13", "no bypass", "fixed", ""),
    ("E5", "client", "openssl_OpenSSL_1_1_1k", "1.3", "tls13", "bypass", "false positive", "s_client accepts any certificate (it only warns)"),
    ("E5", "client", "curl-openssl_OpenSSL_1_1_1k", "1.3", "tls13", "no bypass", "", "curl+OpenSSL checks the certificate"),
    ("E5", "client", "openssl_openssl-3.0.2", "1.3", "tls13", "bypass", "false positive", "s_client accepts any certificate (it only warns)"),
    ("E5", "client", "curl-openssl_openssl-3.0.2", "1.3", "tls13", "no bypass", "", "curl+OpenSSL checks the certificate"),
    ("E6", "server", "erlang_OTP-24.2.1", "1.2", "tls12", "loop", "Table 2", "NoRenegotiation / ApplicationData loop"),
    ("E6", "server", "erlang_OTP-24.2.1", "1.0", "tls10", "loop", "Table 2", "NoRenegotiation / ApplicationData loop"),
    ("E6", "client", "fizz_v2021.06.14.00", "1.3", "tls13", "loop", "Table 2", "ChangeCipherSpec loop"),
    ("E6", "client", "fizz_v2021.02.01.00", "1.3", "tls13", "loop", "Table 2", "ChangeCipherSpec loop"),
    ("E6", "server", "nss_NSS_3_15_5_RTM", "1.2", "tls12", "loop", "Table 2", "NoRenegotiation loop"),
    ("E6", "server", "nss_NSS_3_78_RTM", "1.2", "tls12", "loop", "Table 2", "NoRenegotiation loop"),
    ("E6", "server", "openssl_OpenSSL_1_0_2u", "1.2", "tls12", "loop", "Table 2", "empty ApplicationData loop"),
    ("E6", "server", "openssl_OpenSSL_1_1_1k", "1.2", "tls12", "no loop", "Table 2", "no loop from 1.1.0 on"),
    ("E6", "server", "wolfssl_v4.4.0-stable", "1.2", "tls12", "loop", "CVE-2020-12457", "TLS 1.2 server DoS"),
    ("E6", "server", "wolfssl_v4.5.0-stable", "1.2", "tls12", "info", "CVE-2020-12457 fixed",
     "DoS fixed; the NoRenegotiation loop (a false positive) can still be flagged"),
    ("E6", "server", "wolfssl_v5.2.0-stable", "1.2", "tls12", "loop", "false positive",
     "NoRenegotiation loop flagged, but the server closes after 4 warnings"),
    ("E7", "server", "wolfssl_v4.4.0-stable", "1.3", "tls13", "unsolicited", "Section 7.3", "several wolfSSL versions accept unrequested Cert/CV"),
    ("E7", "server", "wolfssl_v5.2.0-stable", "1.3", "tls13", "info", "Section 7.3", "several wolfSSL versions accept unrequested Cert/CV"),
    ("E8", "server", "openssl_OpenSSL_0_9_8za", "1.0", "tls10", "differs:openssl_OpenSSL_0_9_8zb:ChangeCipherSpec", "CVE-2014-0224", "EarlyCCS up to 0.9.8za, fixed in 0.9.8zb"),
    ("E8", "server", "openssl_OpenSSL_1_0_0l", "1.0", "tls10", "differs:openssl_OpenSSL_1_0_0m:ChangeCipherSpec", "CVE-2014-0224", "EarlyCCS up to 1.0.0l, fixed in 1.0.0m"),
    ("E8", "server", "openssl_OpenSSL_1_0_1h", "1.2", "tls12", "differs:openssl_OpenSSL_1_0_1i:ChangeCipherSpec", "CVE-2014-0224", "EarlyCCS up to 1.0.1h, fixed in 1.0.1i"),
    ("E8", "client", "openssl_OpenSSL_0_9_8zc", "1.0", "freak", "differs:openssl_OpenSSL_0_9_8zd:RSA_EXPORT", "CVE-2015-0204", "FREAK up to 0.9.8zc, fixed in 0.9.8zd"),
    ("E8", "client", "openssl_OpenSSL_1_0_0o", "1.0", "freak", "differs:openssl_OpenSSL_1_0_0p:RSA_EXPORT", "CVE-2015-0204", "FREAK up to 1.0.0o, fixed in 1.0.0p"),
    ("E8", "client", "openssl_OpenSSL_1_0_1j", "1.0", "freak", "differs:openssl_OpenSSL_1_0_1k:RSA_EXPORT", "CVE-2015-0204", "FREAK up to 1.0.1j, fixed in 1.0.1k"),
    ("E9", "server", "wolfssl_v3.12.2-stable", "1.0", "bb-oracle", "bb", "CVE-2017-13099", "ROBOT"),
    ("E9", "server", "wolfssl_v3.13.0-stable", "1.0", "bb-oracle", "no bb", "fixed", ""),
    ("E9", "server", "erlang_OTP-20.0", "1.0", "bb-oracle", "bb", "CVE-2017-1000385", "ROBOT"),
    ("E9", "server", "matrixssl_3.7.2", "1.0", "bb-oracle", "bb", "CVE-2016-6883", ""),
]

# Table 3 of the paper: TLS 1.3 servers (no client authentication) grouped by state machine.
# (family, first version, last version, states). MatrixSSL 4.x can't be built any more (docs, section 9).
TABLE3 = [
    ("erlang", "OTP-24.0.3", "OTP-24.2.1", 9),
    ("gnutls", "3.6.16", "3.7.2", 4),
    ("matrixssl", "4.0.0", "4.1.0", 4),
    ("matrixssl", "4.2.1", "4.3.0", 6),
    ("nss", "NSS_3_39_RTM", "NSS_3_40_RTM", 4),
    ("nss", "NSS_3_41_RTM", "NSS_3_78_RTM", 4),
    ("openssl", "OpenSSL_1_1_1a", "OpenSSL_1_1_1n", 4),
    ("openssl", "openssl-3.0.0", "openssl-3.0.2", 4),
    ("wolfssl", "v3.15.5-stable", "v4.0.0-stable", 7),
    ("wolfssl", "v4.1.0-stable", "v4.6.0-stable", 7),
    ("wolfssl", "v4.7.0-stable", "v4.8.1-stable", 7),
    ("wolfssl", "v5.0.0-stable", "v5.1.1-stable", 7),
    ("wolfssl", "v5.2.0-stable", "v5.2.0-stable", 6),
]

# Section 5 of the paper: 1,400 inferences, 30 in parallel.
PAPER_TIMING = {"mean": 180, "median": 81, "p10": 27, "p90": 480}


def _holds(check, row):
    results = str(row["security_results"])
    if check in ("bypass", "no bypass"):
        return ("authentication bypass" in results) == (check == "bypass")
    if check in ("loop", "no loop"):
        return ("loops found" in results) == (check == "loop")
    if check in ("bb", "no bb"):
        return ("BB oracle" in results) == (check == "bb")
    if check.startswith("states="):
        return row["states"] == int(check.split("=")[1])
    if check == "unsolicited":
        return str(row["unsolicited_client_auth"]) == "True"
    return None


def _observed(row):
    parts = [f"{int(row['states'])} states" if pd.notna(row["states"]) else "", str(row["security_results"])]
    if str(row["unsolicited_client_auth"]) == "True":
        parts.append("unsolicited client auth")
    if pd.notna(row.get("total_time_s")):
        parts.append(f"{row['total_time_s']:.0f} s")
    return "; ".join(p for p in parts if p)


def _verdict(c, exp, learner):
    _, kind, stack, version, scenario, check, _, _ = exp
    runs = c.find(kind, stack, version, scenario)
    runs = runs[runs["learner"] == learner]
    if runs.empty:
        return "– not run", ""
    bad = runs[~runs["ok"]]
    if len(bad) == len(runs):
        why = bad.iloc[0]["sut_problem"] or bad.iloc[0]["status"]
        return f"⚠ {why}", ""
    good = runs[runs["ok"]]
    observed = " | ".join(sorted({_observed(r) for _, r in good.iterrows()}))
    if check.startswith("differs:"):
        _, other_stack, focus = check.split(":", 2)
        other = c.find(kind, other_stack, version, scenario)
        other = other[(other["learner"] == learner) & other["ok"]]
        if other.empty:
            return "– other version not run", observed
        with c.batch():
            differences = rank_differences(diff(c.load(good.iloc[0]["name"]), c.load(other.iloc[0]["name"]),
                                                limit=20, focus=focus))
        if not differences:
            return f"✘ no difference involving {focus}", observed
        first = differences[0]
        return "✔ differ", f"{', '.join(first['inputs'])} -> {first['output_a']} vs {first['output_b']}"
    if check == "info":
        return "ℹ see observed", observed
    holds = [_holds(check, r) for _, r in good.iterrows()]
    verdict = "✔ yes" if all(holds) else "✘ no" if not any(holds) else "≈ mixed"
    return verdict, observed


def checklist(c):
    """Every result of the paper (E1, E3-E9) with this campaign's verdict, per learner."""
    rows = []
    for exp in EXPECTATIONS:
        lstar, observed_lstar = _verdict(c, exp, "L*")
        lsharp, observed_lsharp = _verdict(c, exp, "L#")
        rows.append({"exp": exp[0], "run": f"{exp[1]} {exp[2]} {exp[3]} {exp[4]}", "expect": exp[5],
                     "reference": exp[6], "L*": lstar, "L#": lsharp,
                     "observed": observed_lstar or observed_lsharp, "paper": exp[7]})
    return pd.DataFrame(rows)


def _in_range(family, tag, first, last):
    key = version_key(tag)
    return version_key(first) <= key <= version_key(last)


def table3_check(c):
    """E10: each class of the paper's Table 3 against this campaign's TLS 1.3 servers, per learner.

    A paper class is reproduced when its versions here form one class with the paper's number of states.
    """
    runs = c.runs
    servers = runs[(runs["kind"] == "server") & (runs["scenario"] == "tls13")]
    rows = []
    for family, first, last, states in TABLE3:
        in_range = servers["stack"].map(lambda s: _in_range(family, split_stack(s)[1], first, last))
        members = servers[(servers["family"] == family) & in_range]
        row = {"paper class": f"{family} {version_label(first)}–{version_label(last)}", "paper states": states}
        for learner in ("L*", "L#"):
            mine = members[members["learner"] == learner]
            good = mine[mine["ok"]]
            if mine.empty:
                verdict, observed = "– not run", ""
            elif good.empty:
                verdict, observed = "⚠ runs failed", ""
            else:
                found = [int(x) for x in sorted(good["states"].dropna().unique())]
                n_classes = good["model_hash"].nunique()
                observed = (f"{good['stack'].nunique()} version(s), {'/'.join(map(str, found))} states, "
                            f"{n_classes} class(es)")
                verdict = "✔ yes" if found == [states] and n_classes == 1 else "✘ no"
            row[learner], row[f"{learner} observed"] = verdict, observed
        rows.append(row)
    return pd.DataFrame(rows)


def paper_timing(c):
    """Section 5 (E2) and Table 1 (E1): this campaign's times next to the paper's."""
    runs = c.runs
    rows = []
    for learner, members in runs[runs["ok"]].groupby("learner"):
        times = members["total_time_s"].dropna()
        if times.empty:
            continue
        rows.append({"learner": learner, "runs": len(times), "mean s": round(times.mean()), "median s": round(times.median()),
                     "p10 s": round(times.quantile(0.1)), "p90 s": round(times.quantile(0.9))})
    rows.append({"learner": "paper (L*, 30 parallel)", "runs": 1400, "mean s": PAPER_TIMING["mean"],
                 "median s": PAPER_TIMING["median"], "p10 s": PAPER_TIMING["p10"], "p90 s": PAPER_TIMING["p90"]})
    return pd.DataFrame(rows)


# --- 3. RFC-deviation triage -------------------------------------------------

def triage(c, top=30):
    """Runs to look at first: most flagged (red/orange) and unexpected (uncoloured) transitions."""
    runs = c.runs[c.runs["ok"]].copy()
    if "n_flagged" not in runs:
        raise KeyError("runs.csv has no colour counts: re-run ./summarize-results.sh on this campaign")
    runs["deviations"] = runs["n_flagged"].fillna(0) + runs["n_unexpected"].fillna(0)
    columns = ["group", "stack", "learner", "states", "n_happy", "n_error", "n_flagged", "n_unexpected",
               "security_results", "name"]
    return runs.sort_values(["deviations", "n_flagged"], ascending=False)[columns].head(top)


def deviations(c, name):
    """A run's transitions that are neither happy path (green) nor expected error (grey)."""
    rows = [t for t in c.coloured(name) if t["colour"] not in ("green", "grey", "hidden")]
    return pd.DataFrame(rows, columns=["colour", "src", "input", "output", "dst", "short"])


# --- 4-7. Vulnerability drill-down -----------------------------------------

def flagged_paths(c, name, repeat=6):
    """Each red/orange transition of a run, reached by the shortest path, as a replay command.

    Loops (a transition back to the same state) repeat their message `repeat`
    times, as the paper did to confirm them.
    """
    row, automaton = c.run(name), c.load(name)
    paths = automaton.shortest_paths()
    rows = []
    for t in c.coloured(name):
        if t["colour"] not in ("red", "orange"):
            continue
        inputs = paths.get(t["src"], []) + [t["input"]] * (repeat if t["src"] == t["dst"] else 1)
        rows.append({"colour": t["colour"], "transition": f"{t['src']} --{t['input']} / {t['output']}--> {t['dst']}",
                     "outputs": " | ".join(automaton.run(inputs)),
                     "replay": replay_command(row["kind"], row["stack"], row["tls_version"], row["scenario"], inputs,
                                              row["extra_args"])})
    return pd.DataFrame(rows)


def _by_version(runs, columns):
    order = runs["stack"].map(lambda s: version_key(split_stack(s)[1]))
    return runs.assign(_order=order).sort_values(["group", "family", "_order", "learner"])[columns]


def bypasses(c):
    """Section 7.1: runs flagged with an authentication bypass, by family and version."""
    runs = c.runs
    hits = runs[runs["ok"] & runs["security_results"].str.contains("authentication bypass")]
    return _by_version(hits, ["group", "family", "version", "learner", "states", "class", "name"])


def s_client_vs_curl(c):
    """E5: OpenSSL's s_client against curl+OpenSSL, same version and scenario."""
    runs = c.runs[c.runs["ok"] & (c.runs["kind"] == "client")]
    plain = runs[runs["family"] == "openssl"]
    curl = runs[runs["family"] == "curl-openssl"]
    merged = plain.merge(curl, on=["version", "tls_version", "scenario", "learner"], suffixes=(" s_client", " curl"))
    return merged[["version", "tls_version", "scenario", "learner", "security_results s_client", "security_results curl"]]


def loops(c):
    """Section 7.2: loop findings, with the looping message(s) read from the graphs."""
    runs = c.runs
    hits = runs[runs["ok"] & runs["security_results"].str.contains("loops found")]
    rows = []
    with c.batch():
        for _, row in hits.iterrows():
            looping = sorted({t["input"] for t in c.coloured(row["name"]) if t["colour"] == "orange"})
            rows.append({"group": row["group"], "family": row["family"], "version": row["version"],
                         "learner": row["learner"], "loop on": ", ".join(looping), "name": row["name"],
                         "_order": version_key(split_stack(row["stack"])[1])})
    if not rows:
        return pd.DataFrame(columns=["group", "family", "version", "learner", "loop on", "name"])
    return pd.DataFrame(rows).sort_values(["group", "family", "_order", "learner"]).drop(columns="_order")


def unsolicited(c):
    """Section 7.3: servers that accept client authentication they never asked for."""
    runs = c.runs
    hits = runs[runs["ok"] & (runs["unsolicited_client_auth"].astype(str) == "True")]
    rows = []
    with c.batch():
        for _, row in hits.iterrows():
            found = unsolicited_client_auth(c.load(row["name"]))
            rows.append({"group": row["group"], "family": row["family"], "version": row["version"],
                         "learner": row["learner"],
                         "accepted": "; ".join(f"{t['src']}: {t['input']} / {t['output']}" for t in found),
                         "name": row["name"], "_order": version_key(split_stack(row["stack"])[1])})
    if not rows:
        return pd.DataFrame(columns=["group", "family", "version", "learner", "accepted", "name"])
    return pd.DataFrame(rows).sort_values(["group", "family", "_order", "learner"]).drop(columns="_order")


def bb_oracles(c):
    """App. B.3: bb-oracle runs, and where a malformed ClientKeyExchange is told apart."""
    runs = c.runs
    bb = runs[runs["ok"] & (runs["scenario"] == "bb-oracle")]
    rows = []
    with c.batch():
        for _, row in bb.iterrows():
            states = bb_oracle_states(c.load(row["name"]))
            rows.append({"family": row["family"], "version": row["version"], "learner": row["learner"],
                         "flagged": "BB oracle" in row["security_results"],
                         "distinguishing states": len({s["state"] for s in states}),
                         "example": (f"state {states[0]['state']}: CKE_ok -> {states[0]['ok']}, "
                                     f"{states[0]['malformed']} -> {states[0]['answer']}") if states else "",
                         "name": row["name"], "_order": version_key(split_stack(row["stack"])[1])})
    if not rows:
        return pd.DataFrame(columns=["family", "version", "learner", "flagged", "distinguishing states", "example", "name"])
    return pd.DataFrame(rows).sort_values(["family", "_order", "learner"]).drop(columns="_order")


# --- 8. Evolution across versions -------------------------------------------

def timeline(c, family=None, group=None, learner="L*"):
    """Versions in order with class, states and findings; `changed` marks a new behaviour."""
    runs = c.runs
    runs = runs[runs["converged"].astype(str) == "True"]
    if family:
        runs = runs[runs["family"] == family]
    if group:
        runs = runs[runs["group"] == group]
    if learner:
        runs = runs[runs["learner"] == learner]
    runs = _by_version(runs, ["group", "family", "version", "learner", "states", "class", "sut_problem",
                              "security_results", "model_hash", "name"])
    runs["changed"] = runs.groupby(["group", "family", "learner"])["model_hash"].transform(lambda h: h != h.shift())
    return runs.drop(columns="model_hash")


def change_points(c, learner="L*"):
    """Only the versions where a family's state machine changes (the first version of each family is left out)."""
    t = timeline(c, learner=learner)
    first = t.groupby(["group", "family", "learner"]).cumcount() == 0
    return t[t["changed"] & ~first]


def previous_version(c, name):
    """The run of the version just before this one (same family, group and learner), or None."""
    row = c.run(name)
    t = timeline(c, family=row["family"], group=row["group"], learner=row["learner"])
    names = list(t["name"])
    index = names.index(row["name"]) if row["name"] in names else 0
    return names[index - 1] if index > 0 else None


def diff_runs(c, name_a, name_b, limit=10, focus=None):
    """Shortest input sequences on which two runs (versions, stacks or learners) answer differently.

    focus: only sequences containing an input with this in its name (e.g. "ChangeCipherSpec").
    """
    with c.batch():
        a, b = c.load(name_a), c.load(name_b)
    found = rank_differences(diff(a, b, max(limit, 20), focus))[:limit]
    return pd.DataFrame([{"inputs": ", ".join(d["inputs"]), "a answers": d["output_a"], "b answers": d["output_b"]}
                         for d in found], columns=["inputs", "a answers", "b answers"])


def diff_versions(c, family, version_a, version_b, group, learner="L*", focus=None, limit=10):
    """diff_runs between two versions of a family, by their short version labels ("1.0.1h")."""
    runs = c.runs
    pick = runs[(runs["family"] == family) & (runs["group"] == group) & (runs["learner"] == learner)]
    a, b = pick[pick["version"] == version_a], pick[pick["version"] == version_b]
    if a.empty or b.empty:
        raise KeyError(f"no {learner} run of {family} {version_a if a.empty else version_b} in {group}")
    return diff_runs(c, a.iloc[0]["name"], b.iloc[0]["name"], limit, focus)


# --- 9. Fingerprinting -------------------------------------------------------

def version_ranges(runs):
    """Collapse consecutive versions of a family that share a class into ranges."""
    rows = []
    for (group, family), members in runs.groupby(["group", "family"]):
        members = members.drop_duplicates("stack").copy()
        members["_order"] = members["stack"].map(lambda s: version_key(split_stack(s)[1]))
        current = None
        for _, row in members.sort_values("_order").iterrows():
            if current and current["class"] == row["class"]:
                current["last"], current["versions"] = row["version"], current["versions"] + 1
            else:
                current = {"group": group, "family": family, "first": row["version"], "last": row["version"],
                           "class": row["class"], "states": row["states"], "versions": 1}
                rows.append(current)
    out = pd.DataFrame(rows, columns=["group", "family", "first", "last", "class", "states", "versions"])
    out["states"] = out["states"].astype("Int64")
    out.insert(2, "versions range", out["first"] + "–" + out["last"])
    return out.drop(columns=["first", "last"])


def table3(c, group="server TLS 1.3 tls13", learner="L*"):
    """Section 8.1 / Table 3: the group's state machine classes as version ranges per family."""
    runs = c.runs
    runs = runs[(runs["group"] == group) & runs["ok"] & (runs["learner"] == learner)]
    return version_ranges(runs).sort_values(["class", "family"])


def distinguishing_sequences(c, group):
    """The sequences of distinguishers-<group>.txt (written by summarize.py)."""
    kind, _, version, scenario = group.split(" ", 3)
    text = c.text(f"analysis/distinguishers-{kind}-v{version}-{scenario}.txt") or ""
    return [[x.strip() for x in line.strip().split(",")] for line in text.splitlines()
            if line.startswith("  ") and line.strip()]


def fingerprint_matrix(c, group="server TLS 1.3 tls13", learner="L*"):
    """Each class's answers to the distinguishing sequences: its fingerprint (section 8)."""
    runs = c.runs
    runs = runs[(runs["group"] == group) & runs["ok"] & (runs["learner"] == learner)]
    sequences = distinguishing_sequences(c, group)
    rows = []
    with c.batch():
        for klass, members in runs.groupby("class"):
            automaton = c.load(members.iloc[0]["name"])
            row = {"class": klass, "stacks": ", ".join(sorted(members["stack"].unique()))}
            for index, sequence in enumerate(sequences, 1):
                row[f"seq {index}"] = " | ".join(automaton.run(sequence))
            rows.append(row)
    return pd.DataFrame(rows), pd.DataFrame({"seq": [f"seq {i}" for i in range(1, len(sequences) + 1)],
                                             "inputs": [", ".join(s) for s in sequences]})


def identify(c, observed, group="server TLS 1.3 tls13", learner="L*"):
    """Classes consistent with an unknown stack's answers: {sequence number: "out1 | out2 | ..."}."""
    matrix, _ = fingerprint_matrix(c, group, learner)
    match = matrix
    for number, answer in observed.items():
        match = match[match[f"seq {number}"] == answer]
    return match[["class", "stacks"]]


# --- 10. L* vs L# --------------------------------------------------------------

def lstar_lsharp(c):
    """Per group: pairs, same model, and median L#/L* cost ratios (below 1: L# cheaper)."""
    compare = c.table("compare.csv")
    if compare.empty:
        return compare
    compare["group"] = compare["kind"] + " TLS " + compare["tls_version"].astype(str) + " " + compare["scenario"]
    for column in [col for col in compare if col.startswith("ratio_")]:
        compare[column] = pd.to_numeric(compare[column], errors="coerce")
    both_ok = (compare["lstar_status"] == "ok") & (compare["lsharp_status"] == "ok")
    summary = compare.groupby("group").agg(
        pairs=("stack", "size"),
        both_converged=("stack", lambda s: int(both_ok[s.index].sum())),
        same_model=("same_model", lambda s: int((s.astype(str) == "True").sum())),
        queries=("ratio_n_submitted_queries", "median"),
        learning=("ratio_learning_time_s", "median"),
        equivalence=("ratio_equivalence_time_s", "median"),
        total=("ratio_total_time_s", "median"),
    )
    return summary.round(2).rename(columns={"queries": "L#/L* queries", "learning": "L#/L* learning",
                                            "equivalence": "L#/L* equivalence", "total": "L#/L* total"})


def disagreements(c, limit=20):
    """Pairs where L* and L# both converged on different machines, with their first difference."""
    runs = c.runs
    ok = runs[runs["ok"] & runs["learner"].isin(["L*", "L#"])]
    rows = []
    with c.batch():
        for key, pair in ok.groupby(["kind", "stack", "tls_version", "scenario", "extra_args", "repeat"]):
            if set(pair["learner"]) != {"L*", "L#"} or pair["model_hash"].nunique() == 1:
                continue
            lstar = pair[pair["learner"] == "L*"].iloc[0]
            lsharp = pair[pair["learner"] == "L#"].iloc[0]
            found = diff(c.load(lstar["name"]), c.load(lsharp["name"]), limit=1)
            first = found[0] if found else {"inputs": [], "output_a": "", "output_b": ""}
            rows.append({"group": lstar["group"], "stack": lstar["stack"], "L* states": lstar["states"],
                         "L# states": lsharp["states"], "first difference": ", ".join(first["inputs"]),
                         "L* answers": first["output_a"], "L# answers": first["output_b"]})
            if len(rows) >= limit:
                break
    return pd.DataFrame(rows)


# --- 11. Graphs ----------------------------------------------------------------

SIZE_RE = re.compile(r'(<svg\b[^>]*?)\s(?:width|height)="[^"]*"', re.S)


def _fit(svg):
    """Drop the SVG's fixed size, so it scales to the output width."""
    for _ in range(2):
        svg = SIZE_RE.sub(r"\1", svg, count=1)
    return svg.replace("<svg", '<svg width="100%"', 1)


def select(c, group=None, stack=None, learner=None, flagged=None, status=None, family=None):
    """Runs of campaign c; every filter is optional (stack: substring; learner: "L*" or "L#")."""
    runs = c.runs
    if group:
        runs = runs[runs["group"] == group]
    if family:
        runs = runs[runs["family"] == family]
    if stack:
        runs = runs[runs["stack"].str.contains(stack, case=False, regex=False)]
    if learner:
        runs = runs[runs["learner"] == learner]
    if flagged is not None:
        runs = runs[runs["flagged"] == flagged]
    if status:
        runs = runs[runs["status"] == status]
    return _by_version(runs, list(runs.columns))


def show(c, runs, limit=10):
    """Graph and key facts of each run (a DataFrame of runs, or run names)."""
    from IPython.display import SVG, Markdown, display
    if not isinstance(runs, pd.DataFrame):
        runs = c.runs[c.runs["name"].isin(list(runs))]
    if len(runs) > limit:
        display(Markdown(f"*Showing {limit} of {len(runs)} runs (pass `limit=` for more).*"))
    with c.batch():
        for _, run in runs.head(limit).iterrows():
            facts = [run["group"], run["status"]]
            facts += [f"{int(run['states'])} states"] if pd.notna(run["states"]) else []
            facts += [f"class {run['class']}"] if pd.notna(run["class"]) else []
            facts += [f"{run['total_time_s']:.0f} s"] if pd.notna(run["total_time_s"]) else []
            notes = ([f"**SUT problem: {run['sut_problem']}**"] if run["sut_problem"] else []) \
                + (["**handshake not working**"] if str(run["working"]) == "False" and not run["sut_problem"] else []) \
                + ([f"**{run['security_results']}**"] if run["security_results"] else []) \
                + (["*no colouring rules for this scenario*"] if str(run["colour_rules"]) == "False" else [])
            display(Markdown(f"### {run['stack']} — {run['learner']}\n{' · '.join(facts)}"
                             + (f"  \n{'; '.join(notes)}" if notes else "") + f"  \n`{run['name']}`"))
            svg = c.text(f"{run['name']}/final.svg")
            display(SVG(data=_fit(svg)) if svg else Markdown("*no graph*"))


def show_run(c, text, limit=4):
    """Runs whose name contains text."""
    show(c, c.runs[c.runs["name"].str.contains(text, case=False, regex=False)], limit)
