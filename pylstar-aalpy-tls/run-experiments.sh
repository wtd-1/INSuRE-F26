#!/bin/bash
#
# Batch runner for state machine inference experiments.
# See docs/reproducing-the-paper.md for the full guide.
#
# Usage: ./run-experiments.sh [options] <experiments.tsv>...
#
# Each non-comment line of an experiments file is:
#     kind  image  tls_version  scenario  [extra pylstar-tls arguments...]
# kind is server, srv-auth or client (-> infer-server.sh, infer-srv-auth.sh,
# infer-client.sh); image is e.g. wolfssl:v4.4.0-stable (the tls-test-bed/
# prefix is optional). Fields are separated by tabs or spaces.
#
# Options:
#   --campaign NAME     results go to results/NAME/data/ (default: campaign-<date>)
#   --inferers LIST     comma-separated inferer images, without tls-test-bed/
#                       (default: pylstar-tls,pylstar-tls-lsharp, i.e. L* and L#)
#   --repeat R          run every experiment R times (default: 1)
#   --jobs N            run N inferences in parallel (default: 1)
#   --eq METHOD         equivalence method passed as -E unless a line has its
#                       own -E, e.g. RW:10000:0.1 or BDist:3 (default: RW:10000:0.1)
#   --max-time T        stop a run after T (sleep syntax: 3600, 90m, 4h; default: 4h)
#   --build             build missing stack images with make before running them
#   --prune             remove each stack image once all its runs are done
#   --skip-done         skip runs whose result folder already has final.automaton
#   --dry-run           print the runs and commands without executing them
#
# Per run, results/NAME/data/<run>/ holds pylstar-tls's usual files plus:
#   console.log   everything the inference printed (live progress, L# timing)
#   run.tsv       metadata: command, start/end time, wall time, exit status, load
# results/NAME/data/runner.log has one START/END line per run. data/ is
# git-ignored; ./summarize-results.sh results/NAME writes the tables and graphs
# to results/NAME/analysis/ and a zip of data/ to results/NAME/archive/.
# Runner internals (build logs, locks) are in results/NAME/.runner/.
#
# Ctrl+C, closing the terminal or kill stops the whole campaign: every run in
# progress, its image build and its containers. Runs cut short keep no result;
# the next --skip-done redoes them.

set -e

SCRIPTDIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPTDIR"

# ---------------------------------------------------------------------------
# Single run (internal: called through xargs for parallelism)
# ---------------------------------------------------------------------------

log_line() {
    echo "$(date '+%Y-%m-%dT%H:%M:%S') $*" >> "$DATA_DIR/runner.log"
}

report_end() {  # report_end <name> <status> [wall] [where to look]: runner.log and the terminal
    local name="$1" status="$2" wall="$3" hint="$4" n colour="" reset=""
    log_line "END   $name status=$status${wall:+ wall=$wall}"
    # Count finished runs across the parallel jobs (and keep each status for the final tally).
    n=$( (
        flock 9
        echo "$status" >> "$CAMPAIGN_DIR/.runner/statuses"
        wc -l < "$CAMPAIGN_DIR/.runner/statuses"
    ) 9> "$CAMPAIGN_DIR/.runner/statuses.lock" )
    if [ -t 1 ]; then
        case "$status" in
            ok)      colour=$'\e[32m' ;;
            timeout) colour=$'\e[33m' ;;
            skipped) colour=$'\e[2m' ;;
            *)       colour=$'\e[31m' ;;
        esac
        reset=$'\e[0m'
    fi
    printf '%s [%d/%d] %s%-12s%s %s%s%s\n' "$(date +%H:%M:%S)" "$n" "$N_RUNS" \
        "$colour" "$status" "$reset" "$name" "${wall:+ ($wall)}" "${hint:+  -> $hint}"
}

image_target() {  # tls-test-bed/<family>:<tag> -> containers/<family>/<tag>.docker
    local rest="${1#tls-test-bed/}"
    echo "containers/${rest%%:*}/${rest#*:}.docker"
}

ensure_image() {
    local image="$1" safe="$2"
    docker image inspect "$image" >/dev/null 2>&1 && return 0
    if [ "$BUILD" != 1 ]; then
        echo "image $image is missing (use --build)" >&2
        return 1
    fi
    local target
    target="$(image_target "$image")"
    # One build per image, even with several parallel runs needing it.
    (
        flock 9
        if ! docker image inspect "$image" >/dev/null 2>&1; then
            rm -f "$target"   # stale marker from a pruned image
            log_line "BUILD $image"
            make "$target" > "$CAMPAIGN_DIR/.runner/build-$safe.log" 2>&1
        fi
    ) 9> "$CAMPAIGN_DIR/.runner/build-$safe.lock"
}

release_image() {  # decrement the image's pending run count; prune at zero
    local image="$1" safe="$2"
    (
        flock 9
        local count
        count=$(( $(cat "$CAMPAIGN_DIR/.runner/pending-$safe") - 1 ))
        echo "$count" > "$CAMPAIGN_DIR/.runner/pending-$safe"
        if [ "$count" -le 0 ] && [ "$PRUNE" = 1 ]; then
            docker image rm "$image" >/dev/null 2>&1 && log_line "PRUNE $image" || true
            rm -f "$(image_target "$image")"
        fi
    ) 9> "$CAMPAIGN_DIR/.runner/pending-$safe.lock"
}

run_one() {
    local kind image version scenario extra inferer repeat name safe
    IFS=$'\x1f' read -r kind image version scenario extra inferer repeat name safe <<< "$1"
    local outdir="$DATA_DIR/$name"

    if [ "$SKIP_DONE" = 1 ] && [ -f "$outdir/final.automaton" ]; then
        log_line "SKIP  $name (already done)"
        report_end "$name" skipped
        release_image "$image" "$safe"
        return 0
    fi

    local script
    case "$kind" in
        server)   script=./infer-server.sh ;;
        srv-auth) script=./infer-srv-auth.sh ;;
        client)   script=./infer-client.sh ;;
    esac

    # shellcheck disable=SC2206
    local args=($extra)
    case " $extra " in
        *" -E "*|*" --eq-method "*) ;;
        *) args+=(-E "$EQ") ;;
    esac

    rm -rf "$outdir"
    mkdir -p "$outdir"

    if ! ensure_image "$image" "$safe"; then
        printf 'status\tbuild-failed\n' > "$outdir/run.tsv"
        if [ "$BUILD" = 1 ]; then
            report_end "$name" build-failed "" "$CAMPAIGN_DIR/.runner/build-$safe.log"
        else
            report_end "$name" build-failed "" "image missing: use --build"
        fi
        release_image "$image" "$safe"
        return 0
    fi

    local start end rc status load_start load_end
    load_start="$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || echo -)"
    start="$(date +%s.%N)"
    log_line "START $name"

    INFERER_IMAGE="tls-test-bed/$inferer" RESULTS_DIR="$SCRIPTDIR/$outdir" \
        "$script" "$image" "$version" "$scenario" "${args[@]}" > "$outdir/console.log" 2>&1 &
    local pid=$!
    ( sleep "$MAX_TIME" && kill -TERM "$pid" ) 2>/dev/null &
    local watchdog=$!
    rc=0
    wait "$pid" || rc=$?
    pkill -P "$watchdog" 2>/dev/null || true   # its sleep
    kill "$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true

    # infer-*.sh name their containers tls-{server,client,inferer}-<pid>;
    # make sure none survives a timeout or a crash.
    docker ps --format '{{.Names}}' | grep -E "^tls-(server|client|inferer)-$pid\$" \
        | xargs -r docker kill >/dev/null 2>&1 || true

    end="$(date +%s.%N)"
    load_end="$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || echo -)"
    if [ "$rc" = 0 ] && [ -f "$outdir/final.automaton" ]; then
        status=ok
    elif [ "$rc" = 143 ]; then
        status=timeout
    else
        status=failed
    fi

    {
        printf 'campaign\t%s\n' "$CAMPAIGN"
        printf 'kind\t%s\n' "$kind"
        printf 'image\t%s\n' "$image"
        printf 'tls_version\t%s\n' "$version"
        printf 'scenario\t%s\n' "$scenario"
        printf 'extra_args\t%s\n' "$extra"
        printf 'eq_method\t%s\n' "$EQ"
        printf 'inferer\t%s\n' "$inferer"
        printf 'repeat\t%s\n' "$repeat"
        printf 'jobs\t%s\n' "$JOBS"
        printf 'start_epoch\t%s\n' "$start"
        printf 'end_epoch\t%s\n' "$end"
        printf 'wall_seconds\t%s\n' "$(awk "BEGIN {printf \"%.1f\", $end - $start}")"
        printf 'exit_code\t%s\n' "$rc"
        printf 'status\t%s\n' "$status"
        printf 'loadavg_start\t%s\n' "$load_start"
        printf 'loadavg_end\t%s\n' "$load_end"
        printf 'host\t%s\n' "$(hostname)"
        printf 'command\tINFERER_IMAGE=tls-test-bed/%s %s %s %s %s %s\n' "$inferer" "$script" "$image" "$version" "$scenario" "${args[*]}"
    } > "$outdir/run.tsv"

    local hint=""
    [ "$status" = ok ] || hint="$outdir/console.log"
    report_end "$name" "$status" "$(awk "BEGIN {printf \"%.0f\", $end - $start}")s" "$hint"
    release_image "$image" "$safe"
}

if [ "$1" = "--internal-run" ]; then
    run_one "$2"
    exit 0
fi

# ---------------------------------------------------------------------------
# Main: parse options, expand experiments into runs, execute them
# ---------------------------------------------------------------------------

usage() {
    sed -n '3,38p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-1}"
}

CAMPAIGN="campaign-$(date +%Y%m%d-%H%M%S)"
INFERERS="pylstar-tls,pylstar-tls-lsharp"
REPEAT=1
JOBS=1
EQ="RW:10000:0.1"
MAX_TIME=4h
BUILD=0
PRUNE=0
SKIP_DONE=0
DRY_RUN=0
FILES=()

while [ $# -gt 0 ]; do
    case "$1" in
        --campaign)  CAMPAIGN="$2"; shift 2 ;;
        --inferers)  INFERERS="$2"; shift 2 ;;
        --repeat)    REPEAT="$2"; shift 2 ;;
        --jobs)      JOBS="$2"; shift 2 ;;
        --eq)        EQ="$2"; shift 2 ;;
        --max-time)  MAX_TIME="$2"; shift 2 ;;
        --build)     BUILD=1; shift ;;
        --prune)     PRUNE=1; shift ;;
        --skip-done) SKIP_DONE=1; shift ;;
        --dry-run)   DRY_RUN=1; shift ;;
        -h|--help)   usage 0 ;;
        -*)          echo "Unknown option: $1" >&2; usage ;;
        *)           FILES+=("$1"); shift ;;
    esac
done
[ ${#FILES[@]} -gt 0 ] || usage

CAMPAIGN_DIR="results/$CAMPAIGN"
DATA_DIR="$CAMPAIGN_DIR/data"   # run folders and runner.log (git-ignored, zipped by summarize-results.sh)
export CAMPAIGN CAMPAIGN_DIR DATA_DIR EQ MAX_TIME BUILD PRUNE SKIP_DONE JOBS SCRIPTDIR N_RUNS

slug() {  # make a string safe for a folder name
    # printf, not echo: echo would swallow arguments such as -E
    printf '%s\n' "$*" | sed -e 's/^-*//' -e 's/[[:space:]]\{1,\}/_/g' -e 's/[^A-Za-z0-9._=-]//g' -e 's/--*/-/g'
}

# Expand experiments x repeats x inferers into run lines (fields separated by \x1f, which unlike tabs never collapse),
# grouped by stack image (so --prune can free disk space early).
RUNS="$(mktemp)"
trap 'rm -f "$RUNS" "$RUNS.sorted"' EXIT
IFS=',' read -r -a INFERER_LIST <<< "$INFERERS"
for file in "${FILES[@]}"; do
    [ -f "$file" ] || { echo "No such file: $file" >&2; exit 1; }
    while read -r kind image version scenario extra; do
        case "$kind" in ''|'#'*) continue ;; esac
        case "$kind" in
            server|srv-auth|client) ;;
            *) echo "Invalid kind \"$kind\" in $file" >&2; exit 1 ;;
        esac
        [ -n "$scenario" ] || { echo "Incomplete line in $file: $kind $image $version" >&2; exit 1; }
        extra="${extra%%#*}"                       # allow trailing comments
        extra="${extra#"${extra%%[![:space:]]*}"}"  # trim (in bash: echo/xargs would eat -E)
        extra="${extra%"${extra##*[![:space:]]}"}"
        image="tls-test-bed/${image#tls-test-bed/}"
        stack="${image#tls-test-bed/}"
        stack="${stack//:/_}"
        safe="$(slug "$stack")"
        extra_slug="$(slug "$extra")"
        for r in $(seq 1 "$REPEAT"); do
            for inferer in "${INFERER_LIST[@]}"; do
                name="$kind--$stack--$scenario--v$version${extra_slug:+--$extra_slug}--$inferer--r$r"
                printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' \
                    "$kind" "$image" "$version" "$scenario" "$extra" "$inferer" "$r" "$name" "$safe"
            done
        done
    done < "$file"
done > "$RUNS"
# Drop duplicates (the same experiment listed twice would share a folder).
N_DUPLICATES=$(cut -d$'\x1f' -f8 "$RUNS" | sort | uniq -d | wc -l)
[ "$N_DUPLICATES" = 0 ] || echo "Note: $N_DUPLICATES duplicate run(s) listed more than once; each is run once."
awk -F'\037' '!seen[$8]++' "$RUNS" | sort -s -t $'\x1f' -k2,2 > "$RUNS.sorted"

N_RUNS=$(( $(wc -l < "$RUNS.sorted") ))
N_IMAGES=$(cut -d$'\x1f' -f2 "$RUNS.sorted" | sort -u | wc -l)
echo "Campaign $CAMPAIGN: $N_RUNS runs on $N_IMAGES stack images, $JOBS in parallel, -E $EQ"

if [ "$DRY_RUN" = 1 ]; then
    while IFS=$'\x1f' read -r kind image version scenario extra inferer repeat name safe; do
        case "$kind" in server) s=infer-server.sh ;; srv-auth) s=infer-srv-auth.sh ;; client) s=infer-client.sh ;; esac
        case " $extra " in *" -E "*) e="" ;; *) e="-E $EQ" ;; esac
        echo "[$name] INFERER_IMAGE=tls-test-bed/$inferer RESULTS_DIR=$DATA_DIR/$name ./$s $image $version $scenario $extra $e"
    done < "$RUNS.sorted"
    exit 0
fi

command -v flock >/dev/null || { echo "flock is required (util-linux)" >&2; exit 1; }
mkdir -p "$CAMPAIGN_DIR/.runner" "$DATA_DIR"
# Pending run count per image, for --prune.
cut -d$'\x1f' -f9 "$RUNS.sorted" | sort | uniq -c | while read -r count safe; do
    echo "$count" > "$CAMPAIGN_DIR/.runner/pending-$safe"
done
: > "$CAMPAIGN_DIR/.runner/statuses"   # one line per finished run of this invocation
log_line "CAMPAIGN $CAMPAIGN runs=$N_RUNS images=$N_IMAGES jobs=$JOBS eq=$EQ inferers=$INFERERS repeat=$REPEAT"
echo "Each run is reported below as it finishes; full log: $DATA_DIR/runner.log"

descendants() {  # every process started (directly or not) by $1
    local child
    for child in $(pgrep -P "$1" 2>/dev/null); do
        echo "$child"
        descendants "$child"
    done
}

stop_campaign() {  # on Ctrl+C / closed terminal / kill: end every run, build and container
    trap '' INT TERM HUP   # don't interrupt the cleanup itself
    echo >&2
    echo "Stopping campaign $CAMPAIGN: ending its runs, builds and containers..." >&2
    local pids pattern
    pids="$(descendants $$ | tr '\n' ' ')"
    # infer-*.sh name their containers tls-{server,client,inferer}-<their pid>
    pattern="^tls-(server|client|inferer)-($(echo $pids | tr ' ' '|'))\$"
    if [ -n "${pids// /}" ]; then
        # shellcheck disable=SC2086
        kill -TERM $pids 2>/dev/null || true
        sleep 2
        # shellcheck disable=SC2086
        kill -KILL $pids 2>/dev/null || true
        # twice: a container may come up while its script is being stopped
        for _ in 1 2; do
            docker ps --format '{{.Names}}' | grep -E "$pattern" | xargs -r docker kill >/dev/null 2>&1 || true
            sleep 1
        done
    fi
    log_line "CAMPAIGN $CAMPAIGN interrupted"
    local tally
    tally="$(sort "$CAMPAIGN_DIR/.runner/statuses" | uniq -c | awk '{printf "%s%s %s", sep, $1, $2; sep=", "}')"
    echo "Stopped. Finished before the interruption: ${tally:-none}." >&2
    echo "Continue with the same command plus --skip-done." >&2
    exit 130
}
trap stop_campaign INT TERM HUP

# In the background, so that the trap runs as soon as a signal arrives (bash
# would otherwise wait for xargs to finish first).
xargs -d '\n' -P "$JOBS" -n 1 "$SCRIPTDIR/$(basename "$0")" --internal-run < "$RUNS.sorted" &
wait $! || true

log_line "CAMPAIGN $CAMPAIGN finished"
echo "Done: $(sort "$CAMPAIGN_DIR/.runner/statuses" | uniq -c | awk '{printf "%s%s %s", sep, $1, $2; sep=", "}')."
echo "Summarize with: ./summarize-results.sh $CAMPAIGN_DIR"
