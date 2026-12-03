#!/usr/bin/env python
"""Copy the learned state machines of selected runs of a campaign into one folder.

Standard library only: runs on the host, no Docker image needed.

Usage:
  extract_automata.py <campaign> [filters] [--format svg,dot,automaton] [--out DIR]
  extract_automata.py <campaign> -i          # asks for each filter, showing the values
  extract_automata.py <campaign> [filters] --list   # only show what matches

<campaign> is a campaign folder (results/<campaign>) or just its name. Runs are
described by the campaign's runs.csv (analysis/, or else archive/*-analysis.zip)
and their files are read from data/ when it is unzipped, else straight from
archive/<campaign>-data.zip, so nothing needs to be unzipped first.

Filters (combined with AND; a filter's values are combined with OR):
  --kind client,server,srv-auth
  --stack openssl          a value without wildcards matches any stack
                           containing it; with wildcards, the whole name:
                           'openssl_OpenSSL_1_0_1*'
  --tls-version 1.2        also 12, v1.2
  --scenario tls12,freak   tls10 tls12 tls13 freak bb-oracle
  --inferer lstar          lstar = pylstar-tls, lsharp = pylstar-tls-lsharp
  --status ok
  --where COLUMN OP VALUE  any runs.csv column; OP is = != > < >= <= or ~
                           (contains). An empty value means empty, so
                           'security_results!=' keeps runs with findings.
                           Repeat --where for several conditions.
Values are case-insensitive; * ? [] wildcards work in every filter.

Output (default results/<campaign>/extracted/, git-ignored):
  <run>.svg / .dot / .automaton   final.<ext> of each matching run
  index.csv                       the matching runs' runs.csv rows + files copied
--group-by kind,tls_version puts the files in sub-folders, e.g. client/1.2/.
--clean empties the output folder first.

Examples:
  extract_automata.py full-paper --kind server --tls-version 1.3 --inferer lsharp
  extract_automata.py full-paper --stack 'openssl_OpenSSL_1_0_1*' --scenario tls12 --format all
  extract_automata.py full-paper --where 'security_results!=' --group-by scenario
  extract_automata.py full-paper --where 'n_unexpected>0' --where working=True --list
"""

import argparse
import collections
import csv
import fnmatch
import glob
import io
import os
import re
import shutil
import sys
import zipfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FORMATS = ("svg", "dot", "automaton")
INFERER_ALIASES = {"lstar": "pylstar-tls", "l*": "pylstar-tls",
                   "lsharp": "pylstar-tls-lsharp", "l#": "pylstar-tls-lsharp"}
# (runs.csv column, command-line option, prompt) in the order -i asks for them
FILTERS = (
    ("kind", "kind", "Kind"),
    ("tls_version", "tls_version", "TLS version"),
    ("scenario", "scenario", "Scenario"),
    ("inferer", "inferer", "Inferer (lstar / lsharp)"),
    ("stack", "stack", "Stack"),
    ("status", "status", "Status"),
)
WHERE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(!=|>=|<=|=|>|<|~)(.*)$")


# ---------------------------------------------------------------------------
# Reading a campaign
# ---------------------------------------------------------------------------


def find_campaign(arg):
    for path in (arg, os.path.join(REPO_ROOT, "results", arg)):
        if os.path.isdir(path):
            return os.path.abspath(path)
    sys.exit(f"error: no campaign folder {arg!r} (nor {os.path.join(REPO_ROOT, 'results', arg)})")


class RunFiles:
    """Files of the campaign's runs: data/ if unzipped, else the data zips."""

    def __init__(self, campaign):
        self.campaign = campaign
        self.zips = []
        if not os.path.isdir(os.path.join(campaign, "data")):
            # the full data zip first: the subset zip only has some runs
            paths = sorted(glob.glob(os.path.join(campaign, "archive", "*-data*.zip")),
                           key=lambda p: ("subset" in os.path.basename(p), p))
            for path in paths:
                archive = zipfile.ZipFile(path)  # pylint: disable=consider-using-with
                self.zips.append((archive, set(archive.namelist())))

    def describe(self):
        if not self.zips:
            return os.path.join(self.campaign, "data")
        return ", ".join(os.path.relpath(z.filename, self.campaign) for z, _ in self.zips)

    def read(self, run, filename):
        if not self.zips:
            path = os.path.join(self.campaign, run, filename)
            if os.path.exists(path):
                with open(path, "rb") as fd:
                    return fd.read()
            return None
        entry = f"{run}/{filename}"
        for archive, names in self.zips:
            if entry in names:
                return archive.read(entry)
        return None

    def run_tsvs(self):
        """(run folder, run.tsv text) of every run, for campaigns without runs.csv."""
        if not self.zips:
            for path in glob.glob(os.path.join(self.campaign, "**", "run.tsv"), recursive=True):
                run = os.path.relpath(os.path.dirname(path), self.campaign).replace(os.sep, "/")
                with open(path, encoding="utf-8", errors="replace") as fd:
                    yield run, fd.read()
            return
        seen = set()
        for archive, names in self.zips:
            for name in sorted(names):
                if name.endswith("/run.tsv") and name not in seen:
                    seen.add(name)
                    yield name[:-len("/run.tsv")], archive.read(name).decode("utf-8", "replace")


def load_runs(campaign, files):
    """runs.csv rows and where they came from."""
    for path in (os.path.join(campaign, "analysis", "runs.csv"),
                 os.path.join(campaign, "analysis", "analysis", "runs.csv")):
        if os.path.exists(path):
            with open(path, encoding="utf-8", newline="") as fd:
                return list(csv.DictReader(fd)), os.path.relpath(path, campaign)
    for path in sorted(glob.glob(os.path.join(campaign, "archive", "*-analysis.zip"))):
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if name.endswith("runs.csv"):
                    text = archive.read(name).decode("utf-8")
                    where = f"{os.path.relpath(path, campaign)}:{name}"
                    return list(csv.DictReader(io.StringIO(text, newline=""))), where
    # No summary yet: what each run's run.tsv says
    rows = []
    for run, text in files.run_tsvs():
        meta = dict(line.split("\t", 1) for line in text.splitlines() if "\t" in line)
        image = meta.get("image", "")
        stack = image.split("/", 1)[-1].replace(":", "_")
        rows.append({"name": run, "kind": meta.get("kind", ""), "stack": stack,
                     "tls_version": meta.get("tls_version", ""), "scenario": meta.get("scenario", ""),
                     "inferer": meta.get("inferer", ""), "repeat": meta.get("repeat", ""),
                     "status": meta.get("status", "")})
    if not rows:
        sys.exit(f"error: {campaign} has no runs.csv, analysis zip or run.tsv files")
    return rows, "run.tsv files (no runs.csv: run summarize-results.sh for more columns)"


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


def split_values(values):
    """['a,b', 'c'] -> ['a', 'b', 'c']"""
    return [v.strip() for value in values or () for v in value.split(",") if v.strip()]


def normalise(column, value):
    value = value.strip().lower()
    if column == "tls_version":
        value = value.lstrip("v")
        if re.fullmatch(r"1[0-3]", value):
            value = f"{value[0]}.{value[1]}"
    if column == "inferer":
        value = INFERER_ALIASES.get(value, value)
    return value


def matches(column, actual, wanted):
    """Does the runs.csv value match one of the wanted values?"""
    actual = actual.lower()
    for value in wanted:
        value = normalise(column, value)
        if any(c in value for c in "*?["):
            if fnmatch.fnmatchcase(actual, value):
                return True
        elif column == "stack" and value in actual:
            return True
        elif actual == value:
            return True
    return False


def parse_where(text, columns):
    match = WHERE.match(text)
    if not match:
        sys.exit(f"error: --where {text!r}: expected COLUMN OP VALUE, OP one of = != > < >= <= ~")
    column, op, value = match.group(1), match.group(2), match.group(3).strip()
    if column not in columns:
        sys.exit(f"error: --where {text!r}: no column {column!r}; runs.csv has: {', '.join(columns)}")
    return column, op, value


def holds(condition, row):
    column, op, value = condition
    actual = (row.get(column) or "").strip()
    if op == "~":
        return value.lower() in actual.lower()
    if op in ("=", "!="):
        equal = fnmatch.fnmatchcase(actual.lower(), value.lower())
        return equal if op == "=" else not equal
    try:
        a, b = float(actual), float(value)
    except ValueError:
        return False  # empty or not a number: never > / <
    return {">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]


def select(rows, filters, conditions):
    return [r for r in rows
            if all(matches(col, r.get(col, ""), wanted) for col, wanted in filters.items() if wanted)
            and all(holds(c, r) for c in conditions)]


def describe_filters(filters, conditions):
    parts = [f"{col}={','.join(wanted)}" for col, wanted in filters.items() if wanted]
    parts += [f"{c}{op}{v}" for c, op, v in conditions]
    return " ".join(parts) or "(no filters: every run)"


# ---------------------------------------------------------------------------
# Interactive mode
# ---------------------------------------------------------------------------


def stack_family(stack):
    """curl-openssl_OpenSSL_1_0_0a -> curl-openssl"""
    return stack.split("_", 1)[0]


def show_values(rows, column):
    if column == "stack":
        counts = collections.Counter(stack_family(r.get("stack", "")) for r in rows)
        print(f"  {len(set(r.get('stack', '') for r in rows))} stacks in these families "
              "(type a family, part of a name, or a wildcard pattern such as openssl_OpenSSL_1_0_1*):")
    else:
        counts = collections.Counter(r.get(column, "") for r in rows)
    for value, count in sorted(counts.items()):
        print(f"    {value or '(empty)':<32} {count:>6} runs")


def ask(prompt, default=""):
    try:
        answer = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    except EOFError:
        print()
        sys.exit("aborted")
    return answer or default


def interactive(rows, filters, conditions, args, columns):
    print("Press Enter to keep every value. Several values: comma-separated. Wildcards: * ?\n")
    for column, _, prompt in FILTERS:
        if column not in columns:
            continue
        current = select(rows, filters, conditions)
        print(f"{prompt}  ({len(current)} runs match so far)")
        show_values(current, column)
        answer = ask(f"  {prompt}", ",".join(filters.get(column) or []))
        filters[column] = split_values([answer])
        print()
    print(f"{len(select(rows, filters, conditions))} runs match.")
    print("More conditions on any runs.csv column, e.g. working=True, states>4, security_results!=")
    print(f"  columns: {', '.join(columns)}")
    while True:
        answer = ask("  condition (Enter when done)")
        if not answer:
            break
        conditions.append(parse_where(answer, columns))
        print(f"  {len(select(rows, filters, conditions))} runs match.")
    print()
    if args.list:
        return
    args.format = ask(f"Formats ({', '.join(FORMATS)}, all)", args.format)
    args.out = ask("Output folder", args.out)
    args.group_by = ask("Sub-folders by columns, e.g. kind,tls_version (Enter: none)", args.group_by or "")


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def safe(text):
    return re.sub(r"[^A-Za-z0-9._+-]", "_", text) or "_"


def list_runs(selected):
    width = max((len(r["name"].rsplit("/", 1)[-1]) for r in selected), default=0)
    for r in selected:
        extra = "  ".join(f"{k}={r[k]}" for k in ("states", "working", "security_results")
                          if r.get(k) not in (None, ""))
        print(f"  {r['name'].rsplit('/', 1)[-1]:<{width}}  {r.get('status', ''):<12} {extra}")


def extract(selected, files, out_dir, formats, group_by, clean):
    if clean and os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    copied, missing, index = 0, [], []
    for row in selected:
        run = row["name"]
        base = run.rsplit("/", 1)[-1]
        sub = os.path.join(out_dir, *(safe(row.get(col, "")) for col in group_by))
        written = []
        for ext in formats:
            content = files.read(run, f"final.{ext}")
            if content is None:
                continue
            os.makedirs(sub, exist_ok=True)
            target = os.path.join(sub, f"{base}.{ext}")
            with open(target, "wb") as fd:
                fd.write(content)
            written.append(os.path.relpath(target, out_dir).replace(os.sep, "/"))
        if written:
            copied += 1
        else:
            missing.append(row)
        index.append(dict(row, files=" ".join(written)))
    columns = list(selected[0].keys()) + ["files"] if selected else ["name", "files"]
    with open(os.path.join(out_dir, "index.csv"), "w", encoding="utf-8", newline="") as fd:
        writer = csv.DictWriter(fd, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(index)
    return copied, missing


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n", 1)[0],
        epilog=__doc__.split("\n\n", 2)[2], formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("campaign", help="results/<campaign> folder, or the campaign's name")
    for column, option, _ in FILTERS:
        parser.add_argument(f"--{option.replace('_', '-')}", dest=column, action="append", metavar="VALUES")
    parser.add_argument("--where", action="append", default=[], metavar="COND",
                        help="condition on any runs.csv column, e.g. 'states>4'")
    parser.add_argument("--format", default="svg", help="svg, dot, automaton (comma-separated) or all")
    parser.add_argument("--out", help="output folder (default: <campaign>/extracted)")
    parser.add_argument("--group-by", help="sub-folders by these runs.csv columns, e.g. kind,tls_version")
    parser.add_argument("--clean", action="store_true", help="empty the output folder first")
    parser.add_argument("--list", action="store_true", help="only list the matching runs")
    parser.add_argument("-i", "--interactive", action="store_true", help="ask for each filter")
    parser.add_argument("-y", "--yes", action="store_true", help="do not ask before copying many runs")
    args = parser.parse_args()

    campaign = find_campaign(args.campaign)
    files = RunFiles(campaign)
    rows, source = load_runs(campaign, files)
    columns = list(rows[0].keys())
    print(f"{os.path.basename(campaign)}: {len(rows)} runs (from {source}); files from {files.describe()}")
    args.out = args.out or os.path.join(campaign, "extracted")

    filters = {column: split_values(getattr(args, column)) for column, _, _ in FILTERS}
    conditions = [parse_where(w, columns) for w in args.where]
    if args.interactive:
        print()
        interactive(rows, filters, conditions, args, columns)

    selected = select(rows, filters, conditions)
    print(f"{len(selected)} runs match: {describe_filters(filters, conditions)}")
    if args.list:
        list_runs(selected)
        return
    if not selected:
        return

    formats = list(FORMATS) if args.format.strip().lower() == "all" else split_values([args.format.lower()])
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        sys.exit(f"error: unknown format {', '.join(unknown)}: use {', '.join(FORMATS)} or all")
    group_by = split_values([args.group_by or ""])
    bad = [c for c in group_by if c not in columns]
    if bad:
        sys.exit(f"error: --group-by {', '.join(bad)}: not a runs.csv column")

    if (args.interactive or len(selected) > 500) and not args.yes:
        if ask(f"Copy {', '.join(formats)} of {len(selected)} runs to {args.out}? (y/n)", "y").lower() != "y":
            return
    copied, missing = extract(selected, files, args.out, formats, group_by, args.clean)
    print(f"{copied} runs copied to {args.out} (index.csv lists them)")
    if missing:
        statuses = collections.Counter(r.get("status", "") or "?" for r in missing)
        print(f"{len(missing)} runs had no final.{'/'.join(formats)} (status: "
              + ", ".join(f"{n} {s}" for s, n in statuses.most_common()) + ")")


if __name__ == "__main__":
    main()
