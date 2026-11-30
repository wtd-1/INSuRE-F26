#!/bin/bash
#
# Summarize inference results into CSV tables and graphs, and zip them with the
# raw data (see tools/analysis/summarize.py and docs/reproducing-the-paper.md).
#
# Usage: ./summarize-results.sh [results-dir] [--no-bdist] [--no-graphs] [--rerender] [--no-zip]
#
#   results-dir defaults to results/; usually it is one campaign, results/NAME.
#   Every inference folder below it is read, and the tables are written to
#   <results-dir>/analysis/, with a Jupyter notebook, explore-NAME.ipynb,
#   that shows them and the graphs. Every run with a final.automaton gets
#   final.dot and final.svg (as ./automaton2dot.sh draws them). Then data/ and
#   analysis/ (both git-ignored) are zipped to results/NAME/archive/NAME-data.zip
#   and NAME-analysis.zip, the part that is committed.
#
#   --no-bdist   skip the (slower) distinguishing bound computation
#   --no-graphs  draw no graphs
#   --rerender   redraw graphs that are already up to date
#   --no-zip     do not write the archives
#
# Needs the tls-test-bed/automaton2dot image (make containers/tools/automaton2dot.docker).

set -e

TARGET="${1:-results}"
case "$TARGET" in --*) TARGET=results ;; *) shift || true ;; esac
[ -d "$TARGET" ] || { echo "Error: $TARGET is not a directory" >&2; exit 1; }
TARGET="$(cd "$TARGET" && pwd)"

SCRIPTDIR="$(cd "$(dirname "$0")" && pwd)"

docker run --rm \
           --user "$(id -u):$(id -g)" \
           -e PYTHONWARNINGS=ignore \
           -e RESULTS_NAME="$(basename "$TARGET")" \
           -v "$TARGET":/data \
           -v "$SCRIPTDIR/tools/analysis":/analysis:ro \
           tls-test-bed/automaton2dot python /analysis/summarize.py /data "$@"
