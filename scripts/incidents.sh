#!/usr/bin/env bash
# Incident memory CLI — used by sub-agents to query and log incidents.
#
# Usage:
#   ./scripts/incidents.sh log --alert "High Error Rate" --severity critical --status firing \
#       --cluster platform-dev --service backend --fingerprint abc123 --verdict real \
#       --action pending_escalation --cause "MR !432 caused OOM" --related-mr "https://gitlab.com/..."
#   ./scripts/incidents.sh mark-escalated --id 42 [--escalation-of <paged fingerprint>]
#
#   ./scripts/incidents.sh check --alert "High Error Rate" [--cluster platform-dev] [--days 7]
#   ./scripts/incidents.sh fingerprint --fp abc123def
#   ./scripts/incidents.sh patterns [--days 7]
#   ./scripts/incidents.sh briefing [--days 7]
#   ./scripts/incidents.sh resolve --id 42 --resolution "MR reverted"
#   ./scripts/incidents.sh correct --id 42 --verdict noise --by Leo
#   ./scripts/incidents.sh kedb-stats [--days 7] [--json]
#   ./scripts/incidents.sh logged [--days 7]    (JSON: every row's fingerprint, alert name and time; read-only)

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# INCIDENTS_DB exists so the tests can point at a scratch database; production uses the default
# The channel keeps its state in SRE_DATA_DIR (channels/data-dir.ts); the default database is there too.
DB="${INCIDENTS_DB:-${SRE_DATA_DIR:-$SCRIPT_DIR/../data}/incidents.db}"
# The runbook proposal store slack-sre keeps beside the database (channels/proposal-store.ts)
KEDB_PROPOSALS="$(dirname "$DB")/kedb-proposals.json"
# The escalations slack-sre keeps beside the database (channels/escalation-store.ts): what was
# actually paged. `escalated` is recorded only against it; see require_page.
ESCALATIONS="$(dirname "$DB")/slack-escalations.json"
# How recent the page behind an `escalated` incident must be: the agent's own escalate call for
# that fingerprint, or the critical escalation --escalation-of names. Matches the escalate tool's
# 2 h staleness window for critical (ESCALATION_STALE_CRITICAL_MS).
readonly ESCALATION_LINK_WINDOW_MIN=120

# Every value reaching SQL goes through one of these two helpers, never string interpolation.
# Arguments come from alert labels and sub-agent output, so they are attacker-influenced:
# a fingerprint or cluster name containing a quote used to be able to rewrite the query.

# Encode text as a hex blob literal cast back to TEXT. The literal can only contain
# [0-9a-f], so no input can terminate it, whatever quotes or semicolons it carries.
sql_text() {
    printf "CAST(X'%s' AS TEXT)" "$(printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n')"
}

# Validate a non-negative integer argument; anything else is a usage error, not a default.
# At most 9 digits: every count, id and day window fits, and SQLite never sees an
# integer large enough to overflow or turn into a float.
sql_int() {
    local name="$1" value="$2"
    if [[ ! "$value" =~ ^[0-9]{1,9}$ ]]; then
        echo "Invalid $name: expected a non-negative integer of at most 9 digits, got '$value'" >&2
        exit 1
    fi
    printf '%s' "$value"
}

# Bounds on the startup briefing (see `briefing`): alert classes listed per section, and
# the longest name or cause shown before it is clipped.
readonly BRIEFING_CLASSES=10
readonly BRIEFING_NAME_CHARS=80
readonly BRIEFING_CAUSE_CHARS=160

# SQL for <expression> on one line and at most <max> characters, ending in "…" when
# clipped. Line breaks become spaces, so a multi-line cause cannot break the line layout.
sql_clip() {
    local flat="replace(replace($1, char(13), ' '), char(10), ' ')" max="$2"
    printf "CASE WHEN length(%s) > %d THEN substr(%s, 1, %d) || '…' ELSE %s END" \
        "$flat" "$max" "$flat" "$((max - 1))" "$flat"
}

# more_classes <count> <command>: the line saying how many classes the section left out.
more_classes() {
    if (( $1 > BRIEFING_CLASSES )); then
        echo "  … and $(( $1 - BRIEFING_CLASSES )) more alert classes: $2"
    fi
}

# Vocabularies the CLI validates. VERDICTS is incidents.verdict's; ACTION_LADDER is the KEDB's
# (sre-kedb schema), lowest first; CORROBORATION_RESULTS are what a sub-agent reports per check.
readonly VERDICTS="real noise false_positive known_issue flapping"
# "unavailable": the channel could not consult the KEDB at triage (no checkout, timeout).
# "not_alert": an incident with no alert behind it (a manual report, a Slack request): there was
# no triage, so it is not an alert for kedb-stats and was never "unavailable" or "unreported".
readonly KEDB_MATCHES="exact family none unavailable not_alert"
# What the channel itself records: every kind of triage result.
readonly KEDB_RECORD_MATCHES="exact family none unavailable"
readonly ACTION_LADDER="ignore log fyi ticket escalate page"
readonly CORROBORATION_RESULTS="pass fail not-run"
readonly KEDB_ID_RE='^[a-z0-9][a-z0-9-]*/(_family|[a-z0-9][a-z0-9-]*)$'
readonly KEDB_REV_RE='^[0-9a-f]{7,40}$'

# one_of <name> <value> <allowed words>: the value, or a usage error naming what is allowed.
one_of() {
    local name="$1" value="$2" allowed="$3" word
    for word in $allowed; do
        if [ "$value" = "$word" ]; then printf '%s' "$value"; return 0; fi
    done
    echo "Invalid $name: expected one of: $allowed; got '$value'" >&2
    exit 1
}

# matching <name> <value> <ERE>: the value when it matches the pattern, or a usage error.
matching() {
    local name="$1" value="$2" pattern="$3"
    if [[ ! "$value" =~ $pattern ]]; then
        echo "Invalid $name: '$value' does not match $pattern" >&2
        exit 1
    fi
    printf '%s' "$value"
}

# SQL for an optional text value: NULL when empty, so "not reported" stays distinguishable
# from an empty report in the KEDB columns.
sql_text_or_null() {
    if [ -z "$1" ]; then printf 'NULL'; else sql_text "$1"; fi
}

# Where the channel keeps its KEDB record of the alert with this fingerprint
# (channels/kedb-triage-record.ts): <data dir>/alert-payloads/<fingerprintDir>/kedb.json, the
# data dir being SRE_DATA_DIR for the channel and the database's directory here. When both
# are set and name different directories the record cannot be trusted to be the channel's, so
# that is an error. The directory name is the channel's fingerprintDir: the fingerprint itself
# when a plain token, else a hash.
kedb_triage_record_path() {
    local fp="$1" dir data_dir
    data_dir="$(dirname "$DB")"
    if [ -n "${SRE_DATA_DIR:-}" ] && [ "$(realpath -m "$data_dir")" != "$(realpath -m "$SRE_DATA_DIR")" ]; then
        echo "Refused: the database is in $data_dir but SRE_DATA_DIR is $SRE_DATA_DIR, where the channel writes its KEDB records; unset INCIDENTS_DB or point it into SRE_DATA_DIR" >&2
        return 1
    fi
    if [[ "$fp" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
        dir="$fp"
    else
        dir="h-$(printf '%s' "$fp" | sha256sum | cut -c1-32)"
    fi
    printf '%s/alert-payloads/%s/kedb.json' "$data_dir" "$dir"
}

# Fills the KEDB_* variables from the channel's record for $FP, and refuses (non-zero) when
# there is none or it is not a valid record: an incident row never goes in without its KEDB
# fields. Called only when the caller passed no KEDB flag at all: the two sources are never mixed.
fill_kedb_from_channel_record() {
    local how="pass them from the alert's channel meta: --kedb-match exact|family|none (with --kedb-id, --kedb-rev, --kedb-predicted-verdict and --kedb-predicted-action when the meta has them), or --kedb-match unavailable when the meta says so; an incident with no alert behind it (a manual report) takes --kedb-match not_alert"
    local record kind values problem fields
    if [ -z "$FP" ]; then
        echo "Refused: no KEDB fields. Without --fingerprint the channel's KEDB record cannot be found; pass --fingerprint (the alert's), or $how" >&2
        return 1
    fi
    record="$(kedb_triage_record_path "$FP")" || return 1
    if [ ! -f "$record" ]; then
        echo "Refused: no KEDB fields. The channel has no KEDB record for fingerprint '$FP' (never triaged here, or older than 7 days); $how" >&2
        return 1
    fi
    kind="$(jq -r type "$record" 2> /dev/null)"
    if [ -z "$kind" ]; then
        echo "Refused: the channel's KEDB record $record is empty or not valid JSON (unreadable); $how" >&2
        return 1
    fi
    if [ "$kind" != "object" ]; then
        echo "Refused: the channel's KEDB record $record is a JSON $kind, expected an object; $how" >&2
        return 1
    fi
    if ! values="$(jq -er 'if (.kedb_match | type) != "string" then error("kedb_match is missing, null or not a string")
        elif ([.kedb_id, .kedb_rev, .kedb_predicted_verdict, .kedb_predicted_action] | all(. == null or type == "string") | not) then error("a KEDB field is not a string")
        else .kedb_match, (.kedb_id // ""), (.kedb_rev // ""), (.kedb_predicted_verdict // ""), (.kedb_predicted_action // ""), "end" end' "$record" 2>&1)"; then
        echo "Refused: the channel's KEDB record $record is invalid: ${values#jq: error*: }; $how" >&2
        return 1
    fi
    # The closing "end" line keeps $(...) from trimming the empty fields before it.
    mapfile -t fields <<< "$values"
    if ! [[ " $KEDB_RECORD_MATCHES " == *" ${fields[0]} "* ]]; then
        echo "Refused: the channel's KEDB record $record is invalid: kedb_match '${fields[0]}' is not one of: $KEDB_RECORD_MATCHES; $how" >&2
        return 1
    fi
    KEDB_MATCH="${fields[0]}" KEDB_ID="${fields[1]}" KEDB_REV="${fields[2]}" KEDB_PRED_VERDICT="${fields[3]}" KEDB_PRED_ACTION="${fields[4]}"
    problem="$(kedb_flag_problems 2>&1)" || {
        echo "Refused: the channel's KEDB record $record is invalid: ${problem//--kedb-/kedb_}; $how" >&2
        return 1
    }
}

# The first thing wrong with the KEDB_* variables, on stderr and non-zero, or nothing. Empty
# optional values are fine; an exact or family match names its entry.
kedb_flag_problems() {
    (
        [ -z "$KEDB_MATCH" ] || one_of --kedb-match "$KEDB_MATCH" "$KEDB_MATCHES" > /dev/null
        [ -z "$KEDB_ID" ] || matching --kedb-id "$KEDB_ID" "$KEDB_ID_RE" > /dev/null
        [ -z "$KEDB_REV" ] || matching --kedb-rev "$KEDB_REV" "$KEDB_REV_RE" > /dev/null
        [ -z "$KEDB_PRED_VERDICT" ] || one_of --kedb-predicted-verdict "$KEDB_PRED_VERDICT" "$VERDICTS" > /dev/null
        [ -z "$KEDB_PRED_ACTION" ] || one_of --kedb-predicted-action "$KEDB_PRED_ACTION" "$ACTION_LADDER" > /dev/null
        if [ "$KEDB_MATCH" = "not_alert" ] && { [ -n "$KEDB_ID" ] || [ -n "$KEDB_REV" ] || [ -n "$KEDB_PRED_VERDICT" ] || [ -n "$KEDB_PRED_ACTION" ]; }; then
            echo "--kedb-match not_alert takes no other --kedb-* flag" >&2
            exit 1
        fi
        if [ -n "$KEDB_ID" ] && [ "$KEDB_MATCH" != "exact" ] && [ "$KEDB_MATCH" != "family" ]; then
            echo "--kedb-id needs --kedb-match exact or family" >&2
            exit 1
        fi
        if { [ "$KEDB_MATCH" = "exact" ] || [ "$KEDB_MATCH" = "family" ]; } && [ -z "$KEDB_ID" ]; then
            echo "--kedb-match $KEDB_MATCH needs --kedb-id" >&2
            exit 1
        fi
    )
}

# Run SQL read from stdin against the database. The statement never travels as a
# command-line argument: hex-encoded values double its size, and a long cause or note
# would otherwise hit the kernel's argument length limit ("Argument list too long").
# -bail makes any SQL error a non-zero exit.
sql_run() {
    sqlite3 -bail "$@" "$DB"
}

# Time windows compare created_at, which is stored as strftime('%Y-%m-%dT%H:%M:%SZ'), against a
# bound in the same format. datetime('now', ...) gives "YYYY-MM-DD HH:MM:SS", and as text "T"
# sorts after " ": every row of the bound's own day compared as later than it, whatever its time.

CMD="${1:-help}"
shift || true

# Ensure DB exists. kedb-stats and logged are read-only: they neither create nor migrate the database.
if [ "$CMD" != "kedb-stats" ] && [ "$CMD" != "logged" ]; then
    mkdir -p "$(dirname "$DB")"
    if [ ! -f "$DB" ]; then
        sqlite3 "$DB" < "$SCRIPT_DIR/incidents-db-init.sql"
    fi
fi

# KEDB columns on incidents (plan §6). The init SQL runs only when the file is missing, so an
# existing database gains them here, on any command, idempotently: a column is added only when
# pragma table_info does not list it. Two invocations racing may both try; the loser's ALTER
# fails with "duplicate column", which is fine as long as the column exists afterwards.
# escalation_of: the fingerprint of the paged escalation an incident rode on (mark-escalated).
readonly KEDB_COLUMNS="kedb_id kedb_rev kedb_match kedb_predicted_verdict kedb_predicted_action corroboration operator_verdict operator_verdict_by operator_verdict_at escalation_of"
ensure_kedb_columns() {
    local existing column error
    existing="$(sql_run <<< "SELECT name FROM pragma_table_info('incidents');")" || return 1
    for column in $KEDB_COLUMNS; do
        grep -qx "$column" <<< "$existing" && continue
        if ! error="$(sql_run <<< "ALTER TABLE incidents ADD COLUMN ${column} TEXT;" 2>&1)"; then
            if ! sql_run <<< "SELECT name FROM pragma_table_info('incidents');" | grep -qx "$column"; then
                echo "Could not add column ${column} to incidents in $DB: $error" >&2
                return 1
            fi
        fi
    done
}
if [ "$CMD" != "kedb-stats" ] && [ "$CMD" != "logged" ]; then
    ensure_kedb_columns || exit 1
fi

# require_page <fingerprint> [<escalation_of fingerprint>]: succeed only when the operators were
# paged for this incident, else say on stderr what to do and fail.
#
# 2026-10-30: prod Postgres went read-only and every alert of it was logged "escalated" with
# causes like "Already escalated", while the only Slack activity was replies in stale, quiet
# threads. Nobody was paged. So `escalated` now needs one of:
# - a live (not superseded) escalation of this fingerprint, and the escalate tool called for it
#   within ESCALATION_LINK_WINDOW_MIN, so it went through the re-page rules; or
# - --escalation-of naming a live critical escalation posted within that window: the page this
#   incident rides on.
require_page() {
    local fp="$1" link="${2:-}" target mode state now_ms
    local how="Call the escalate tool for ${fp} first (it pages a prod critical even inside an outage's thread, and re-pages a stale one), then: incidents.sh mark-escalated --id <incident id>. A sub-agent logs --action pending_escalation and leaves the page to the main agent."
    if [ -n "$link" ]; then target="$link" mode=link; else target="$fp" mode=own; fi

    if [ ! -f "$ESCALATIONS" ]; then
        echo "Refused: nothing has been paged; there is no escalation store at $ESCALATIONS. $how" >&2
        return 1
    fi
    now_ms=$(( $(date +%s) * 1000 ))
    if ! state="$(jq -r --arg fp "$target" --arg mode "$mode" --argjson now "$now_ms" --argjson window "$(( ESCALATION_LINK_WINDOW_MIN * 60000 ))" '
        if type != "array" then error("not an array") else . end
        | (map(select(.alertFingerprint == $fp)) | first) as $e
        | if $e == null then "none"
          elif $e.superseded == true then "superseded"
          elif $mode == "own" then
            (($now - ($e.lastRequestedAt // $e.escalatedAt)) / 60000 | floor) as $age
            | if $age > ($window / 60000) then "stale \($age)" else "ok" end
          elif $e.severity != "critical" then "not_critical \($e.severity)"
          else
            (($now - $e.escalatedAt) / 60000 | floor) as $age
            | if $age > ($window / 60000) then "stale \($age)" else "ok" end
          end' "$ESCALATIONS" 2>&1)"; then
        echo "Refused: the escalation store $ESCALATIONS is unreadable (${state:0:200}), so no page can be confirmed. Tell the operators in Slack directly." >&2
        return 1
    fi

    case "$mode:$state" in
        *:ok) return 0 ;;
        own:none) echo "Refused: nothing was paged for fingerprint ${fp}. $how If it rides on an outage already paged as critical in the last ${ESCALATION_LINK_WINDOW_MIN} min, pass --escalation-of <that escalation's fingerprint>." >&2 ;;
        own:superseded) echo "Refused: the escalation of ${fp} was superseded (replaced, or retired unanswered), so it pages nobody. $how" >&2 ;;
        own:stale*) echo "Refused: escalate was last called for ${fp} ${state#stale } min ago, more than ${ESCALATION_LINK_WINDOW_MIN}. $how" >&2 ;;
        link:none) echo "Refused: --escalation-of ${link}: no escalation of that fingerprint exists. Escalate this alert itself. $how" >&2 ;;
        link:superseded) echo "Refused: --escalation-of ${link} was superseded and pages nobody. Escalate this alert itself. $how" >&2 ;;
        link:not_critical*) echo "Refused: --escalation-of ${link} is a ${state#not_critical } escalation, which paged nobody. Escalate this alert itself as critical (with raised_from and raise_reason when its label is lower). $how" >&2 ;;
        link:stale*) echo "Refused: --escalation-of ${link} was posted ${state#stale } min ago, more than ${ESCALATION_LINK_WINDOW_MIN}: page the operators now. Escalate this alert itself. $how" >&2 ;;
        *) echo "Refused: unexpected escalation state '${state}' for ${target}" >&2 ;;
    esac
    return 1
}

# -- kedb-stats (plan §6, "Metrics") ---------------------------------------------------------
# Read-only: the database is opened -readonly, the KEDB checkout is only read with git, and the
# proposal store only with jq.
#
# Definitions, all over the window's firing incidents (status = 'firing', created within --days):
# - match rate: kedb_match = 'exact' / alerts. A row logged without KEDB fields (kedb_match
#   NULL: only rows from before the write path required them) counts as an alert and not as a
#   match, and is reported apart as `unreported`; `unavailable` rows (the channel could not
#   consult the KEDB) are counted apart too.
# - precision: among exact matches that carry a predicted verdict, the share where
#   COALESCE(operator_verdict, verdict) = the predicted verdict AND the alert did not re-fire
#   as real (same fingerprint, or same alert and cluster) within 24 h of a benign verdict.
# - escalations avoided, per entry: (escalated / fired of its alerts in the 30 days before the
#   entry's first commit) x matched fires since, minus the escalations those fires actually
#   needed. `escalated` and `pending_escalation` both count as escalations: a sub-agent logs
#   the latter, and the page it asked for was owed all the same. Never clipped at zero. An entry whose alert did not fire in that baseline, or that
#   has no commit in the KEDB's history, is listed as skipped, not counted as zero.
# - wrong: entry revisions (kedb_id, kedb_rev) with at least KEDB_WRONG_MIN mispredictions in
#   the window; a revised entry starts again from zero. Lists the incident ids.
# - stale: entries on disk first committed over KEDB_STALE_DAYS ago with no match since.
# - loop: proposals created in the window, from the store slack-sre keeps.
readonly KEDB_BASELINE_DAYS=30
readonly KEDB_STALE_DAYS=30
readonly KEDB_WRONG_MIN=2
readonly KEDB_UNCOVERED_MIN_FIRES=3
readonly KEDB_UNCOVERED_LISTED=5
readonly KEDB_OPEN_PROPOSALS='["pending","approved","failed","stale"]'
readonly SQL_TS_FORMAT='%Y-%m-%dT%H:%M:%SZ'
readonly KEDB_ESCALATED="('escalated','pending_escalation')"
readonly KEDB_BENIGN="('noise','false_positive','known_issue')"

# The proposal store's numbers for kedb-stats: what was proposed in the window, what is open, and
# the median time from posting to approval.
readonly KEDB_LOOP_JQ='            [.proposals | group_by(.id)[] | max_by(.rev)] as $latest
            | [$latest[] | select(.created_at >= $since_ms)] as $made
            | [$latest[] | select(.status as $s | $open | index($s))] as $pending
            | { loop: { proposed: ($made | length),
                        applied: ([$made[] | select(.status == "applied")] | length),
                        rejected: ([$made[] | select(.status == "rejected")] | length),
                        expired: ([$made[] | select(.status == "expired")] | length),
                        pending: [$pending | sort_by(.posted_at // .created_at)[] | {id, entry_id, age_days: (($now_ms - (.posted_at // .created_at)) / 86400000 | floor)}],
                        median_hours_to_approval:
                          ([$made[] | select(.approval != null and .posted_at != null) | ((.approval.ts | tonumber) * 1000 - .posted_at) / 3600000] | sort
                           | length as $n
                           | if $n == 0 then null
                             elif $n % 2 == 1 then .[($n - 1) / 2]
                             else (.[$n / 2 - 1] + .[$n / 2]) / 2 end
                           | if . == null then null else (. * 100 | round) / 100 end) },
                open_by_entry: ([$pending[] | {key: .entry_id, value: .id}] | reverse | from_entries) }'

# The text of `kedb-stats` (no --json), rendered from the JSON on stdin.
kedb_stats_text() {
    jq -r '
        def pct: if . == null then "n/a" else "\(. * 100 | round)%" end;
        if .alerts == 0 then
            "KEDB stats: no alerts in the last \(.window_days) days (since \(.since))."
        else
            "KEDB stats: last \(.window_days) days (since \(.since))",
            "Match rate: \(.match_rate | pct) (\(.exact) exact of \(.alerts) alerts; \(.family) family, \(.none) none, \(.lookup_unavailable) KEDB unavailable at triage, \(.unreported) logged without KEDB fields)",
            "Predictions right: \(.predictions.right) of \(.predictions.checked) (\(.predictions.precision | pct)); \(.predictions.refired_real) re-fired as real within 24 h"
        end,
        (if .escalations_avoided == null then "Escalations avoided: unavailable (\(.unavailable.kedb))"
         else "Escalations avoided: \(.escalations_avoided.total)"
              + ([.escalations_avoided.entries[] | "  \(.entry_id): \(.avoided) (expected \(.expected), actual \(.actual_escalations), \(.matched_fires) matched)"] | map("\n" + .) | add // "")
              + ([.escalations_avoided.skipped[] | "\n  \(.entry_id): skipped, \(.reason)"] | add // "") end),
        (if (.wrong | length) == 0 then "Wrong entries: none"
         else "Wrong entries:", (.wrong[] | "  \(.entry_id): \(.mispredictions) mispredictions\(if .open_proposal then ", review proposed (\(.open_proposal))" else "" end)") end),
        (if .stale == null then "Stale entries: unavailable (\(.unavailable.kedb))"
         elif (.stale | length) == 0 then "Stale entries: none"
         else "Stale entries (no match in \($stale_days) days): \(.stale | join(", "))" end),
        (if .loop == null then "Loop: unavailable (\(.unavailable.loop))"
         else "Loop: \(.loop.proposed) proposed, \(.loop.applied) applied, \(.loop.rejected) rejected, \(.loop.expired) expired, \(.loop.pending | length) pending"
              + (if .loop.median_hours_to_approval == null then "" else "; median \(.loop.median_hours_to_approval) h to approval" end) end),
        (if (.uncovered | length) == 0 then empty
         else "No entry yet (fired \($uncovered_min)+ times):", (.uncovered[] | "  \(.alert_name) on \(.location) (\(.fires)x)") end)
    ' --argjson stale_days "$KEDB_STALE_DAYS" --argjson uncovered_min "$KEDB_UNCOVERED_MIN_FIRES"
}

kedb_stats() {
    local days=7 json=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --days)
                if [[ $# -lt 2 ]]; then echo "Invalid --days: a value is required" >&2; exit 1; fi
                days="$2"; shift 2;;
            --json) json=1; shift;;
            *) echo "Unknown arg: $1" >&2; exit 1;;
        esac
    done
    days="$(sql_int --days "$days")" || exit 1
    if (( days < 1 )); then
        echo "Invalid --days: expected at least 1, got '$days'" >&2
        exit 1
    fi
    if [ ! -f "$DB" ]; then
        echo "No incidents database at $DB; kedb-stats reads it and never creates it" >&2
        exit 1
    fi
    if ! sql_run -readonly <<< "SELECT name FROM pragma_table_info('incidents');" | grep -qx kedb_match; then
        echo "$DB has no KEDB columns yet; run any other incidents.sh command (briefing) once to migrate it, then retry" >&2
        exit 1
    fi

    local since_sql="strftime('${SQL_TS_FORMAT}', 'now', '-${days} days')"
    # not_alert rows (a manual incident, no alert behind it) are not alerts: out of the denominator.
    local window="status = 'firing' AND created_at > ${since_sql} AND kedb_match IS NOT 'not_alert'"
    local matched="kedb_match IN ('exact','family')"
    local since counts predictions wrong uncovered
    since="$(sql_run -readonly <<< "SELECT ${since_sql};")" || exit 1

    counts="$(sql_run -readonly <<< "SELECT json_object('alerts', COUNT(*), 'exact', COALESCE(SUM(kedb_match = 'exact'), 0), 'family', COALESCE(SUM(kedb_match = 'family'), 0), 'none', COALESCE(SUM(kedb_match = 'none'), 0), 'lookup_unavailable', COALESCE(SUM(kedb_match = 'unavailable'), 0), 'unreported', COALESCE(SUM(kedb_match IS NULL), 0), 'match_rate', CASE WHEN COUNT(*) > 0 THEN round(1.0 * SUM(kedb_match = 'exact') / COUNT(*), 4) END) FROM incidents WHERE ${window};")" || exit 1

    # An exact match is mispredicted when the verdict that stands (the operator's, else the
    # agent's) differs from the entry's prediction, or the alert re-fired as real within 24 h
    # of a benign verdict.
    local judged="WITH exact_rows AS (
        SELECT i.id AS id, i.kedb_id AS kedb_id, i.kedb_rev AS kedb_rev, COALESCE(i.operator_verdict, i.verdict) AS effective, i.kedb_predicted_verdict AS predicted,
            (COALESCE(i.operator_verdict, i.verdict) IN ${KEDB_BENIGN} AND EXISTS (
                SELECT 1 FROM incidents r
                WHERE r.id != i.id AND COALESCE(r.operator_verdict, r.verdict) = 'real'
                  AND r.created_at > i.created_at AND r.created_at <= strftime('${SQL_TS_FORMAT}', i.created_at, '+24 hours')
                  AND ((i.fingerprint != '' AND r.fingerprint = i.fingerprint) OR (r.alert_name = i.alert_name AND r.cluster = i.cluster)))) AS refired
        FROM incidents i
        WHERE i.status = 'firing' AND i.created_at > ${since_sql} AND i.kedb_match = 'exact' AND i.kedb_predicted_verdict IS NOT NULL
    ), judged AS (SELECT id, kedb_id, kedb_rev, refired, (effective != predicted OR refired) AS wrong FROM exact_rows)"
    predictions="$(sql_run -readonly <<< "${judged} SELECT json_object('checked', COUNT(*), 'right', COALESCE(SUM(NOT wrong), 0), 'precision', CASE WHEN COUNT(*) > 0 THEN round(1.0 * SUM(NOT wrong) / COUNT(*), 4) END, 'refired_real', COALESCE(SUM(refired), 0)) FROM judged;")" || exit 1
    wrong="$(sql_run -readonly <<< "${judged} SELECT json_group_array(json_object('entry_id', kedb_id, 'kedb_rev', kedb_rev, 'mispredictions', n, 'incident_ids', json(ids))) FROM (SELECT kedb_id, kedb_rev, SUM(wrong) AS n, (SELECT json_group_array(id) FROM (SELECT j2.id AS id FROM judged j2 WHERE j2.kedb_id = judged.kedb_id AND j2.kedb_rev IS judged.kedb_rev AND j2.wrong ORDER BY j2.id)) AS ids FROM judged GROUP BY kedb_id, kedb_rev HAVING SUM(wrong) >= ${KEDB_WRONG_MIN});")" || exit 1
    uncovered="$(sql_run -readonly <<< "SELECT json_group_array(json_object('alert_name', alert_name, 'location', location, 'fires', fires)) FROM (SELECT alert_name, COALESCE(NULLIF(service, ''), NULLIF(cluster, ''), '?') AS location, COUNT(*) AS fires FROM incidents WHERE ${window} AND kedb_match = 'none' GROUP BY alert_name, location HAVING COUNT(*) >= ${KEDB_UNCOVERED_MIN_FIRES} ORDER BY fires DESC, alert_name LIMIT ${KEDB_UNCOVERED_LISTED});")" || exit 1

    # The KEDB checkout: when each entry was first committed. Each of the two metrics that need
    # it fails on its own, with its reason in `unavailable`, and the reason goes to stderr too;
    # nothing is guessed from the database instead. git's stderr is kept apart from what it
    # prints: a warning is not history.
    local kedb_dir="${SRE_KEDB_DIR:-/home/sre-agent/kedb}" first_commits="" avoided="null" stale="null"
    local avoided_error="" stale_error="" kedb_error="" err_file
    err_file="$(mktemp)" || { echo "kedb-stats: cannot create a temporary file" >&2; exit 1; }
    if [ ! -d "$kedb_dir/entries" ]; then
        kedb_error="no KEDB checkout at ${kedb_dir} (SRE_KEDB_DIR)"
        avoided_error="$kedb_error"
        stale_error="$kedb_error"
    elif ! first_commits="$(kedb_first_commits "$kedb_dir" 2> "$err_file")"; then
        kedb_error="cannot read the KEDB git history in ${kedb_dir}: $(head -c 200 "$err_file" | tr '\n' ' ')"
        avoided_error="$kedb_error"
        stale_error="$kedb_error"
    else
        [ ! -s "$err_file" ] || echo "kedb-stats: git said, reading ${kedb_dir}: $(head -c 300 "$err_file" | tr '\n' ' ')" >&2
        if ! avoided="$(kedb_escalations_avoided "$first_commits" "$window" "$matched" 2> "$err_file")"; then
            avoided="null"
            avoided_error="escalations avoided could not be computed: $(head -c 200 "$err_file" | tr '\n' ' ')"
        fi
        if ! stale="$(kedb_stale_entries "$first_commits" "$matched" 2> "$err_file")"; then
            stale="null"
            stale_error="stale entries could not be computed: $(head -c 200 "$err_file" | tr '\n' ' ')"
        fi
    fi
    rm -f "$err_file"
    [ -z "$kedb_error" ] || echo "kedb-stats: ${kedb_error}" >&2
    [ -z "$avoided_error" ] || [ "$avoided_error" = "$kedb_error" ] || echo "kedb-stats: ${avoided_error}" >&2
    [ -z "$stale_error" ] || [ "$stale_error" = "$kedb_error" ] || echo "kedb-stats: ${stale_error}" >&2

    # The proposal store slack-sre keeps beside the database. No file: no proposal was ever made.
    local loop='null' open_by_entry='{}' loop_error=""
    if [ -f "$KEDB_PROPOSALS" ]; then
        local loop_out
        local since_ms now_ms
        since_ms=$(( ($(date -u +%s) - days * 86400) * 1000 ))
        now_ms=$(( $(date -u +%s) * 1000 ))
        if loop_out="$(jq -c --argjson since_ms "$since_ms" --argjson now_ms "$now_ms" --argjson open "$KEDB_OPEN_PROPOSALS" "$KEDB_LOOP_JQ" "$KEDB_PROPOSALS" 2>&1)"; then
            open_by_entry="$(jq -c '.open_by_entry' <<< "$loop_out")"
            loop="$(jq -c '.loop' <<< "$loop_out")"
        else
            loop_error="cannot read ${KEDB_PROPOSALS}: ${loop_out:0:200}"
        fi
    else
        loop='{"proposed":0,"applied":0,"rejected":0,"expired":0,"pending":[],"median_hours_to_approval":null}'
    fi

    local result
    result="$(jq -n --argjson days "$days" --arg since "$since" --argjson counts "$counts" --argjson predictions "$predictions" \
        --argjson wrong "$wrong" --argjson uncovered "$uncovered" --argjson avoided "$avoided" --argjson stale "$stale" \
        --argjson loop "$loop" --argjson open_by_entry "$open_by_entry" --arg kedb_error "$kedb_error" --arg avoided_error "$avoided_error" --arg stale_error "$stale_error" --arg loop_error "$loop_error" \
        --argjson stale_days "$KEDB_STALE_DAYS" --argjson uncovered_min "$KEDB_UNCOVERED_MIN_FIRES" '
        $counts + { window_days: $days, since: $since, predictions: $predictions,
            escalations_avoided: $avoided,
            wrong: ($wrong | map(. + {open_proposal: ($open_by_entry[.entry_id] // null)}) | sort_by(-.mispredictions, .entry_id, .kedb_rev)),
            stale: $stale, stale_days: $stale_days, loop: $loop, uncovered: $uncovered, uncovered_min_fires: $uncovered_min,
            unavailable: { kedb: (if $kedb_error == "" then null else $kedb_error end), avoided: (if $avoided_error == "" then null else $avoided_error end), stale: (if $stale_error == "" then null else $stale_error end), loop: (if $loop_error == "" then null else $loop_error end) } }')" || exit 1

    if (( json )); then
        printf '%s\n' "$result"
    else
        kedb_stats_text <<< "$result"
    fi
}

# kedb_first_commits <kedb dir>: "<epoch>\t<entry id>" per entry still on disk, the time of the
# commit that added it. Read oldest first, so a rename hands the age of the old path to the new
# one, and a deleted path starts again if it is re-added. An empty history prints nothing.
kedb_first_commits() {
    local dir="$1" log
    git -C "$dir" rev-parse --git-dir > /dev/null || return 1
    if ! git -C "$dir" rev-parse --verify --quiet HEAD > /dev/null; then
        return 0
    fi
    log="$(git -C "$dir" log --reverse -M --name-status --format='@%ct' -- entries)" || return 1
    awk -F'\t' -v dir="$dir" '
        function entry(path) { return (path ~ /^entries\/.*\.md$/) ? substr(path, 9, length(path) - 11) : "" }
        /^@/ { epoch = substr($0, 2); next }
        $1 == "A" { id = entry($2); if (id != "") first[id] = epoch; next }
        $1 == "D" { id = entry($2); if (id != "") delete first[id]; next }
        $1 ~ /^R/ { from = entry($2); to = entry($3); if (to != "") { first[to] = (from != "" && from in first) ? first[from] : epoch; if (from != "") delete first[from] } next }
        END { for (id in first) { path = dir "/entries/" id ".md"; if ((getline line < path) >= 0) { close(path); print first[id] "\t" id } } }
    ' <<< "$log"
}

# kedb_escalations_avoided <first commits> <window sql> <matched sql>: the JSON of the metric.
kedb_escalations_avoided() {
    local commits="$1" window="$2" matched="$3" id first_epoch first rows="" row ids
    ids="$(sql_run -readonly <<< "SELECT DISTINCT kedb_id FROM incidents WHERE ${window} AND kedb_id IS NOT NULL AND ${matched} ORDER BY kedb_id;")" || return 1
    local skipped='[]'
    while IFS= read -r id; do
        [ -n "$id" ] || continue
        first_epoch="$(awk -F'\t' -v id="$id" '$2 == id { print $1 }' <<< "$commits")"
        if [ -z "$first_epoch" ]; then
            skipped="$(jq -c --arg id "$id" '. + [{entry_id: $id, reason: "no commit adds this entry in the KEDB history"}]' <<< "$skipped")"
            continue
        fi
        first="$(date -u -d "@${first_epoch}" +"$SQL_TS_FORMAT")"
        local mine
        mine="kedb_id = $(sql_text "$id") AND ${matched}"
        local escalated="COALESCE(SUM(action IN ${KEDB_ESCALATED}), 0)"
        row="$(sql_run -readonly <<< "SELECT json_object('entry_id', $(sql_text "$id"), 'matched_fires', m, 'actual_escalations', a, 'baseline_fires', b, 'baseline_escalations', e, 'expected', CASE WHEN b > 0 THEN round(1.0 * e / b * m, 2) END, 'avoided', CASE WHEN b > 0 THEN round(1.0 * e / b * m - a, 2) END) FROM (SELECT
            (SELECT COUNT(*) FROM incidents WHERE ${window} AND ${mine} AND created_at >= '${first}') AS m,
            (SELECT ${escalated} FROM incidents WHERE ${window} AND ${mine} AND created_at >= '${first}') AS a,
            (SELECT COUNT(*) FROM incidents WHERE status = 'firing' AND created_at >= strftime('${SQL_TS_FORMAT}', '${first}', '-${KEDB_BASELINE_DAYS} days') AND created_at < '${first}' AND alert_name IN (SELECT alert_name FROM incidents WHERE ${window} AND ${mine})) AS b,
            (SELECT ${escalated} FROM incidents WHERE status = 'firing' AND created_at >= strftime('${SQL_TS_FORMAT}', '${first}', '-${KEDB_BASELINE_DAYS} days') AND created_at < '${first}' AND alert_name IN (SELECT alert_name FROM incidents WHERE ${window} AND ${mine})) AS e);")" || return 1
        rows="${rows}${row}"$'\n'
    done <<< "$ids"
    jq -cs --argjson skipped "$skipped" --argjson days "$KEDB_BASELINE_DAYS" '
        (map(select(.avoided != null))) as $counted
        | { entries: ($counted | sort_by(-.avoided, .entry_id)),
            skipped: ($skipped + [.[] | select(.avoided == null) | {entry_id, reason: "no baseline: the alert did not fire in the \($days) days before the entry was added"}]),
            total: (([$counted[].avoided] | add // 0) * 100 | round / 100) }' <<< "$rows"
}

# kedb_stale_entries <first commits> <matched sql> <days>: the JSON array of entry ids first
# committed more than KEDB_STALE_DAYS ago that nothing has matched since.
kedb_stale_entries() {
    local commits="$1" matched="$2" recent
    recent="$(sql_run -readonly <<< "SELECT json_group_array(DISTINCT kedb_id) FROM incidents WHERE kedb_id IS NOT NULL AND ${matched} AND created_at > strftime('${SQL_TS_FORMAT}', 'now', '-${KEDB_STALE_DAYS} days');")" || return 1
    jq -Rcn --argjson recent "$recent" --argjson cutoff "$(( $(date -u +%s) - KEDB_STALE_DAYS * 86400 ))" '
        [inputs | select(length > 0) | split("\t") | select((.[0] | tonumber) <= $cutoff) | .[1] | select(. as $id | $recent | index($id) | not)] | sort' <<< "$commits"
}

case "$CMD" in
    log)
        # Parse named arguments
        ALERT="" SEVERITY="" STATUS="" CLUSTER="" NAMESPACE="" SERVICE=""
        VERDICT="" ACTION="" CAUSE="" RESOLUTION="" RELATED_MR="" NOTES="" DURATION="" FP=""
        KEDB_ID="" KEDB_REV="" KEDB_MATCH="" KEDB_PRED_VERDICT="" KEDB_PRED_ACTION="" CORROBORATION="" ESCALATION_OF="" KEDB_GIVEN=0
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --alert) ALERT="$2"; shift 2;;
                --severity) SEVERITY="$2"; shift 2;;
                --status) STATUS="$2"; shift 2;;
                --cluster) CLUSTER="$2"; shift 2;;
                --namespace) NAMESPACE="$2"; shift 2;;
                --service) SERVICE="$2"; shift 2;;
                --fingerprint|--fp) FP="$2"; shift 2;;
                --verdict) VERDICT="$2"; shift 2;;
                --action) ACTION="$2"; shift 2;;
                --cause) CAUSE="$2"; shift 2;;
                --resolution) RESOLUTION="$2"; shift 2;;
                --related-mr) RELATED_MR="$2"; shift 2;;
                --notes) NOTES="$2"; shift 2;;
                --duration) DURATION="$2"; shift 2;;
                --kedb-id) KEDB_ID="$2"; KEDB_GIVEN=1; shift 2;;
                --kedb-rev) KEDB_REV="$2"; KEDB_GIVEN=1; shift 2;;
                --kedb-match) KEDB_MATCH="$2"; KEDB_GIVEN=1; shift 2;;
                --kedb-predicted-verdict) KEDB_PRED_VERDICT="$2"; KEDB_GIVEN=1; shift 2;;
                --kedb-predicted-action) KEDB_PRED_ACTION="$2"; KEDB_GIVEN=1; shift 2;;
                --corroboration) CORROBORATION="$2"; shift 2;;
                --escalation-of) ESCALATION_OF="$2"; shift 2;;
                *) echo "Unknown arg: $1"; exit 1;;
            esac
        done

        if [ -z "$ALERT" ] || [ -z "$SEVERITY" ] || [ -z "$VERDICT" ] || [ -z "$ACTION" ]; then
            echo "Required: --alert, --severity, --verdict, --action"
            exit 1
        fi

        # `escalated` means the operators were paged; see require_page.
        if [ -n "$ESCALATION_OF" ] && [ "$ACTION" != "escalated" ]; then
            echo "--escalation-of goes with --action escalated only" >&2
            exit 1
        fi
        if [ "$ACTION" = "escalated" ]; then
            if [ -z "$FP" ]; then
                echo "Refused: --action escalated needs --fingerprint, the alert's, so the page behind it can be checked" >&2
                exit 1
            fi
            require_page "$FP" "$ESCALATION_OF" || exit 1
        fi

        # The KEDB flags. Either the caller passes them, all of them, and they are used as passed;
        # or it passes none and they come from the channel's record of the alert's triage. The two
        # are never mixed: a flag beside a record's would store a row neither source describes.
        # A row never goes in without them. A value must be well formed, whichever its source,
        # since the KEDB metrics are computed from them.
        if [ "$KEDB_GIVEN" = 0 ]; then
            fill_kedb_from_channel_record || exit 1
        else
            if [ -z "$KEDB_MATCH" ]; then
                echo "Refused: --kedb-match is required with any other --kedb-* flag, and may not be empty (exact|family|none|unavailable, or not_alert for an incident with no alert behind it); omit every --kedb-* flag to take them from the channel's record" >&2
                exit 1
            fi
            if ! problem="$(kedb_flag_problems 2>&1)"; then
                echo "$problem" >&2
                exit 1
            fi
            if [ "$KEDB_MATCH" = "not_alert" ] && [ -n "$FP" ]; then
                record="$(kedb_triage_record_path "$FP")" || exit 1
                if [ -f "$record" ]; then
                    echo "Refused: --kedb-match not_alert, but fingerprint '$FP' was triaged as an alert by the channel; omit the KEDB flags to take its record" >&2
                    exit 1
                fi
            fi
        fi
        if [ -n "$CORROBORATION" ]; then
            # A JSON object of check id -> pass|fail|not-run, checked by SQLite's own JSON parser.
            # CASE, not AND: SQLite may evaluate both sides of an AND, and json_type raises on
            # malformed JSON where json_valid only returns 0.
            VALID="$(sql_run <<< "SELECT CASE WHEN json_valid(v) THEN json_type(v) = 'object' AND NOT EXISTS (SELECT 1 FROM json_each(v) WHERE type != 'text' OR value NOT IN ('pass','fail','not-run') OR key NOT GLOB '[a-z0-9]*' OR key GLOB '*[^a-z0-9-]*') ELSE 0 END FROM (SELECT $(sql_text "$CORROBORATION") AS v);")" || exit 1
            if [ "$VALID" != "1" ]; then
                echo "Invalid --corroboration: expected a JSON object of check id -> one of: $CORROBORATION_RESULTS; got '$CORROBORATION'" >&2
                exit 1
            fi
        fi

        DURATION_SQL="NULL"
        if [ -n "$DURATION" ]; then
            DURATION_SQL="$(sql_int --duration "$DURATION")" || exit 1
        fi

        ID="$(sql_run <<< "INSERT INTO incidents (alert_name, fingerprint, severity, status, cluster, namespace, service, verdict, action, cause, resolution, related_mr, notes, investigation_duration_sec, kedb_id, kedb_rev, kedb_match, kedb_predicted_verdict, kedb_predicted_action, corroboration, escalation_of) VALUES ($(sql_text "$ALERT"), $(sql_text "$FP"), $(sql_text "$SEVERITY"), $(sql_text "${STATUS:-firing}"), $(sql_text "$CLUSTER"), $(sql_text "$NAMESPACE"), $(sql_text "$SERVICE"), $(sql_text "$VERDICT"), $(sql_text "$ACTION"), $(sql_text "$CAUSE"), $(sql_text "$RESOLUTION"), $(sql_text "$RELATED_MR"), $(sql_text "$NOTES"), ${DURATION_SQL}, $(sql_text_or_null "$KEDB_ID"), $(sql_text_or_null "$KEDB_REV"), $(sql_text_or_null "$KEDB_MATCH"), $(sql_text_or_null "$KEDB_PRED_VERDICT"), $(sql_text_or_null "$KEDB_PRED_ACTION"), $(sql_text_or_null "$CORROBORATION"), $(sql_text_or_null "$ESCALATION_OF")); SELECT last_insert_rowid();")" || exit 1

        echo "Incident logged: #$ID $ALERT ($VERDICT → $ACTION)"
        ;;

    check)
        # Check recent history for an alert name
        ALERT="" CLUSTER="" DAYS=7
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --alert) ALERT="$2"; shift 2;;
                --cluster) CLUSTER="$2"; shift 2;;
                --days) DAYS="$2"; shift 2;;
                *) shift;;
            esac
        done

        DAYS="$(sql_int --days "$DAYS")" || exit 1
        WHERE="alert_name = $(sql_text "$ALERT") AND created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-${DAYS} days')"
        [ -n "$CLUSTER" ] && WHERE="$WHERE AND cluster = $(sql_text "$CLUSTER")"

        sql_run -header -column <<< "SELECT created_at, verdict, action, cause, resolution FROM incidents WHERE $WHERE ORDER BY created_at DESC LIMIT 10;"
        ;;

    fingerprint)
        # Check if a fingerprint has been seen recently
        FP=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --fp) FP="$2"; shift 2;;
                *) shift;;
            esac
        done

        sql_run -header -column <<< "SELECT created_at, alert_name, verdict, action, cause FROM incidents WHERE fingerprint = $(sql_text "$FP") ORDER BY created_at DESC LIMIT 5;"
        ;;

    patterns)
        # Show recurring patterns from the last N days
        DAYS=7
        [ "${1:-}" = "--days" ] && DAYS="$2"
        DAYS="$(sql_int --days "$DAYS")" || exit 1

        echo "=== Recurring Alerts (last ${DAYS} days) ==="
        sql_run -header -column <<< "SELECT alert_name, cluster, service, COUNT(*) as fires, SUM(CASE WHEN verdict IN ('noise','false_positive','known_issue') THEN 1 ELSE 0 END) as noise, SUM(CASE WHEN verdict = 'real' THEN 1 ELSE 0 END) as real, SUM(CASE WHEN action = 'escalated' THEN 1 ELSE 0 END) as escalated, MAX(created_at) as last_seen FROM incidents WHERE created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-${DAYS} days') GROUP BY alert_name, cluster, service HAVING COUNT(*) > 1 ORDER BY fires DESC;"

        echo ""
        echo "=== Pending Escalations ==="
        sql_run -header -column <<< "SELECT id, created_at, alert_name, cluster, cause FROM incidents WHERE action = 'escalated' AND escalation_acknowledged = 0 AND created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-3 days') ORDER BY created_at DESC;"
        ;;

    briefing)
        # Generate a startup briefing for the main agent. It is pasted into the agent's
        # first prompt, so its size must not grow with the number of incidents: one alert
        # class (263 Trivy findings in 3 days) once made it 50KB. Each section is
        # summarised per alert class, capped at a fixed number of classes, and every
        # free-text value is clipped, so the briefing stays a few KB whatever the database
        # holds. The detail is one `check`, `patterns` or `timeline` away.
        DAYS=7
        [ "${1:-}" = "--days" ] && DAYS="$2"
        DAYS="$(sql_int --days "$DAYS")" || exit 1
        WINDOW="created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-${DAYS} days')"
        NOISY="verdict IN ('noise','false_positive','known_issue')"
        PENDING_WINDOW="action = 'escalated' AND escalation_acknowledged = 0 AND created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-3 days')"
        NAME="$(sql_clip alert_name "$BRIEFING_NAME_CHARS")"
        LOCATION="$(sql_clip "COALESCE(service || ' @ ' || cluster, service, cluster, '?')" "$BRIEFING_NAME_CHARS")"
        CAUSE="CASE WHEN cause IS NOT NULL AND cause != '' THEN ': ' || $(sql_clip cause "$BRIEFING_CAUSE_CHARS") ELSE '' END"

        TOTAL=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${WINDOW};") || exit 1
        NOISE=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${NOISY} AND ${WINDOW};") || exit 1
        REAL=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE verdict = 'real' AND ${WINDOW};") || exit 1
        FIXED=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE action = 'auto_fixed' AND ${WINDOW};") || exit 1
        ESCALATED=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE action = 'escalated' AND ${WINDOW};") || exit 1

        echo "=== SRE Briefing — Last ${DAYS} Days ==="
        echo "Total: ${TOTAL} alerts processed | ${NOISE} noise | ${REAL} real | ${FIXED} auto-fixed | ${ESCALATED} escalated"
        echo ""

        # Recurring noise: one line per alert, service and cluster that was noise 3+ times
        NOISE_CLASSES="SELECT alert_name, NULLIF(service, '') AS service, NULLIF(cluster, '') AS cluster, COUNT(*) AS fires FROM incidents WHERE ${NOISY} AND ${WINDOW} GROUP BY 1, 2, 3 HAVING COUNT(*) >= 3"
        NOISE_COUNT=$(sql_run <<< "SELECT COUNT(*) FROM (${NOISE_CLASSES});") || exit 1
        if [ "$NOISE_COUNT" != "0" ]; then
            echo "Recurring noise (consider tuning):"
            sql_run <<< "SELECT '  - ' || ${NAME} || ' on ' || ${LOCATION} || ' | ' || fires || 'x' FROM (${NOISE_CLASSES}) ORDER BY fires DESC, alert_name LIMIT ${BRIEFING_CLASSES};" || exit 1
            more_classes "$NOISE_COUNT" "./scripts/incidents.sh patterns --days ${DAYS}"
            echo ""
        fi

        # Real incidents: one line per alert, service and cluster, with its latest outcome
        REAL_CLASSES="SELECT *, COUNT(*) OVER (PARTITION BY alert_name, service, cluster) AS fires, ROW_NUMBER() OVER (PARTITION BY alert_name, service, cluster ORDER BY created_at DESC, id DESC) AS latest FROM (SELECT id, created_at, alert_name, NULLIF(service, '') AS service, NULLIF(cluster, '') AS cluster, action, cause FROM incidents WHERE verdict = 'real' AND ${WINDOW})"
        REAL_COUNT=$(sql_run <<< "SELECT COUNT(*) FROM (${REAL_CLASSES}) WHERE latest = 1;") || exit 1
        if [ "$REAL_COUNT" != "0" ]; then
            echo "Recent real incidents (${REAL} in ${REAL_COUNT} alert classes, latest first):"
            sql_run <<< "SELECT '  - [' || date(created_at) || '] ' || ${NAME} || ' on ' || ${LOCATION} || ' — ' || fires || 'x, latest ' || action || ${CAUSE} FROM (${REAL_CLASSES}) WHERE latest = 1 ORDER BY created_at DESC, id DESC LIMIT ${BRIEFING_CLASSES};" || exit 1
            more_classes "$REAL_COUNT" "./scripts/incidents.sh check --alert <name> --days ${DAYS}"
            echo ""
        fi

        # Pending escalations: one line per alert, with every cluster it is pending on
        PENDING_CLASSES="SELECT *, COUNT(*) OVER (PARTITION BY alert_name) AS fires, ROW_NUMBER() OVER (PARTITION BY alert_name ORDER BY created_at DESC, id DESC) AS latest FROM (SELECT id, created_at, alert_name, NULLIF(cluster, '') AS cluster, cause FROM incidents WHERE ${PENDING_WINDOW})"
        PENDING_CLUSTERS="SELECT alert_name, group_concat(DISTINCT NULLIF(cluster, '')) AS clusters FROM incidents WHERE ${PENDING_WINDOW} GROUP BY alert_name"
        PENDING=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${PENDING_WINDOW};") || exit 1
        PENDING_COUNT=$(sql_run <<< "SELECT COUNT(*) FROM (${PENDING_CLASSES}) WHERE latest = 1;") || exit 1
        if [ "$PENDING_COUNT" != "0" ]; then
            echo "Pending escalations (unacknowledged, last 3 days: ${PENDING} in ${PENDING_COUNT} alert classes, latest first):"
            sql_run <<< "SELECT '  - [' || date(p.created_at) || '] ' || ${NAME} || ' — ' || p.fires || 'x' || COALESCE(' on ' || $(sql_clip c.clusters "$BRIEFING_NAME_CHARS"), '') || ' (latest #' || p.id || ')' || ${CAUSE} FROM (${PENDING_CLASSES}) AS p JOIN (${PENDING_CLUSTERS}) AS c USING (alert_name) WHERE p.latest = 1 ORDER BY p.created_at DESC, p.id DESC LIMIT ${BRIEFING_CLASSES};" || exit 1
            more_classes "$PENDING_COUNT" "./scripts/incidents.sh patterns --days 3"
            echo ""
        fi

        # Recommended for escalation and never paged: the 2026-10-30 failure, made visible. A
        # sub-agent logs pending_escalation; the main agent pages and runs mark-escalated within
        # minutes. One still pending after 15 minutes was dropped.
        UNPAGED_WINDOW="action = 'pending_escalation' AND created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-3 days') AND created_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-15 minutes')"
        UNPAGED=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${UNPAGED_WINDOW};") || exit 1
        if [ "$UNPAGED" != "0" ]; then
            echo "Recommended for escalation but never paged (${UNPAGED}, last 3 days; escalate them or log why not):"
            sql_run <<< "SELECT '  - #' || id || ' [' || created_at || '] ' || ${NAME} || ' on ' || ${LOCATION} || ${CAUSE} FROM incidents WHERE ${UNPAGED_WINDOW} ORDER BY created_at DESC, id DESC LIMIT ${BRIEFING_CLASSES};" || exit 1
            if (( UNPAGED > BRIEFING_CLASSES )); then
                echo "  … and $(( UNPAGED - BRIEFING_CLASSES )) more: ./scripts/incidents.sh patterns --days 3"
            fi
            echo ""
        fi

        # KEDB: how its predictions fared, and which entries got it wrong. An entry mispredicts
        # when its predicted verdict differs from the final one: the operator's correction if
        # there is one, else the agent's. Only exact matches predict anything.
        KEDB_ROWS=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE kedb_match IS NOT NULL AND kedb_match != 'not_alert' AND ${WINDOW};") || exit 1
        if [ "$KEDB_ROWS" != "0" ]; then
            FINAL="COALESCE(NULLIF(operator_verdict, ''), verdict)"
            EXACT=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE kedb_match = 'exact' AND ${WINDOW};") || exit 1
            FAMILY=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE kedb_match = 'family' AND ${WINDOW};") || exit 1
            PREDICTED="kedb_match = 'exact' AND kedb_predicted_verdict IS NOT NULL AND ${WINDOW}"
            PREDICTIONS=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${PREDICTED};") || exit 1
            RIGHT=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE ${PREDICTED} AND kedb_predicted_verdict = ${FINAL};") || exit 1
            CORRECTED=$(sql_run <<< "SELECT COUNT(*) FROM incidents WHERE operator_verdict IS NOT NULL AND ${WINDOW};") || exit 1
            echo "KEDB: ${KEDB_ROWS} logged with a KEDB match field | ${EXACT} exact | ${FAMILY} family only | predictions right ${RIGHT}/${PREDICTIONS} | ${CORRECTED} corrected by an operator"

            WRONG_CLASSES="SELECT kedb_id, COUNT(*) AS wrong, group_concat(DISTINCT kedb_predicted_verdict || '→' || ${FINAL}) AS how FROM incidents WHERE ${PREDICTED} AND kedb_predicted_verdict != ${FINAL} GROUP BY kedb_id"
            WRONG_COUNT=$(sql_run <<< "SELECT COUNT(*) FROM (${WRONG_CLASSES});") || exit 1
            if [ "$WRONG_COUNT" != "0" ]; then
                echo "Entries that mispredicted (review them; 2+ is a wrong entry):"
                sql_run <<< "SELECT '  - ' || $(sql_clip kedb_id "$BRIEFING_NAME_CHARS") || ' | ' || wrong || 'x (' || $(sql_clip how "$BRIEFING_NAME_CHARS") || ')' FROM (${WRONG_CLASSES}) ORDER BY wrong DESC, kedb_id LIMIT ${BRIEFING_CLASSES};" || exit 1
                if (( WRONG_COUNT > BRIEFING_CLASSES )); then
                    echo "  … and $(( WRONG_COUNT - BRIEFING_CLASSES )) more entries"
                fi
            fi
            echo ""
        fi

        # Runbook proposals still open (KEDB learning loop, plan §4). slack-sre writes the store;
        # no file means no proposal was ever made. Unreadable, the briefing says so and goes on:
        # the loop refuses to run on it too, and the agent must hear why.
        if [ -f "$KEDB_PROPOSALS" ]; then
            if PROPOSALS_OUT=$(jq -r --argjson now "$(date +%s)" --argjson max "$BRIEFING_CLASSES" '
                [ .proposals | group_by(.id)[] | max_by(.rev)
                  | select(.status == "pending" or .status == "approved" or .status == "failed" or .status == "stale") ]
                | sort_by(.posted_at // .created_at)
                | if length == 0 then empty else
                    "Runbook proposals open (\(length)); approvers answer them in their Slack threads:",
                    (.[:$max][]
                      | "  - \(.id) rev \(.rev) \(.status)\(if .downgrade then " (downgrade)" else "" end): \(.entry_id), incident #\(.incident_id), \((($now * 1000 - (.posted_at // .created_at)) / 86400000) | floor)d old"
                        + (if .status == "failed" then ", retry with apply_runbook_update" elif .status == "stale" then ", re-propose with supersedes" else "" end)
                        + (if .status_reason then " (" + (.status_reason | gsub("[\r\n]+"; " ") | .[0:120]) + ")" else "" end)),
                    (if length > $max then "  … and \(length - $max) more: list_runbook_proposals" else empty end)
                  end' "$KEDB_PROPOSALS" 2>&1); then
                if [ -n "$PROPOSALS_OUT" ]; then
                    printf '%s\n\n' "$PROPOSALS_OUT"
                fi
            else
                echo "Runbook proposals: ${KEDB_PROPOSALS} is unreadable (${PROPOSALS_OUT:0:200}); the learning loop is off until it is fixed."
                echo ""
            fi
        fi

        # An if, not `[ ... ] && echo`: as the last command that form made briefing exit 1
        # whenever incidents existed, and start-agent.sh then appended its failure fallback
        if [ "$TOTAL" = "0" ]; then
            echo "No incidents recorded yet. Fresh start."
        fi
        ;;

    context)
        # Write a context note for an ongoing investigation
        FP="" PHASE="" CONTENT="" AUTHOR="sub-agent" INCIDENT_ID=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --fp) FP="$2"; shift 2;;
                --phase) PHASE="$2"; shift 2;;
                --content) CONTENT="$2"; shift 2;;
                --author) AUTHOR="$2"; shift 2;;
                --incident-id) INCIDENT_ID="$2"; shift 2;;
                *) echo "Unknown arg: $1"; exit 1;;
            esac
        done

        if [ -z "$FP" ] || [ -z "$PHASE" ] || [ -z "$CONTENT" ]; then
            echo "Required: --fp, --phase (triage|investigation|diagnosis|fix|verification|resolution), --content"
            exit 1
        fi

        INCIDENT_ID_SQL="NULL"
        if [ -n "$INCIDENT_ID" ]; then
            INCIDENT_ID_SQL="$(sql_int --incident-id "$INCIDENT_ID")" || exit 1
        fi

        sql_run <<< "INSERT INTO incident_context (fingerprint, incident_id, author, phase, content) VALUES ($(sql_text "$FP"), ${INCIDENT_ID_SQL}, $(sql_text "$AUTHOR"), $(sql_text "$PHASE"), $(sql_text "$CONTENT"));" || exit 1
        echo "Context saved: [$PHASE] for $FP"
        ;;

    timeline)
        # Get the full investigation timeline for a fingerprint
        FP=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --fp) FP="$2"; shift 2;;
                *) shift;;
            esac
        done

        if [ -z "$FP" ]; then
            echo "Required: --fp <fingerprint>"
            exit 1
        fi

        echo "=== Incident Timeline for $FP ==="
        echo ""

        # Incident log entries
        echo "--- Incident Log ---"
        sql_run -header -column <<< "SELECT id, created_at, alert_name, severity, verdict, action, cause, resolution FROM incidents WHERE fingerprint = $(sql_text "$FP") ORDER BY created_at;"

        echo ""
        echo "--- Investigation Context ---"
        sql_run -separator '' <<< "SELECT '[' || created_at || '] [' || phase || '] (' || author || ') ' || content FROM incident_context WHERE fingerprint = $(sql_text "$FP") ORDER BY created_at;"
        ;;

    mark-escalated)
        # The main agent, after the escalate tool paged for an incident a sub-agent logged as
        # pending_escalation: record it as escalated, which require_page holds to a real page.
        ID="" ESCALATION_OF=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --id) ID="$2"; shift 2;;
                --escalation-of) ESCALATION_OF="$2"; shift 2;;
                *) echo "Unknown arg: $1" >&2; exit 1;;
            esac
        done

        if [ -z "$ID" ]; then
            echo "Required: --id <incident id> [--escalation-of <paged fingerprint>]" >&2
            exit 1
        fi
        ID="$(sql_int --id "$ID")" || exit 1

        ROW="$(sql_run <<< "SELECT COUNT(*) || ' ' || COALESCE(MAX(fingerprint), '') FROM incidents WHERE id = ${ID};")" || exit 1
        if [ "${ROW%% *}" != "1" ]; then
            echo "No incident with id $ID; nothing marked" >&2
            exit 1
        fi
        FP="${ROW#* }"
        if [ -z "$FP" ]; then
            echo "Refused: incident $ID was logged without a fingerprint, so no page can be tied to it. Log the alert again with --fingerprint." >&2
            exit 1
        fi
        require_page "$FP" "$ESCALATION_OF" || exit 1

        sql_run <<< "UPDATE incidents SET action = 'escalated', escalation_of = $(sql_text_or_null "$ESCALATION_OF") WHERE id = ${ID};" || exit 1
        echo "Incident $ID marked escalated${ESCALATION_OF:+ (rides on the page for $ESCALATION_OF)}."
        ;;

    resolve)
        # Mark an escalation as acknowledged/resolved
        ID="" RESOLUTION=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --id) ID="$2"; shift 2;;
                --resolution) RESOLUTION="$2"; shift 2;;
                *) shift;;
            esac
        done

        if [ -z "$ID" ]; then
            echo "Required: --id"
            exit 1
        fi
        ID="$(sql_int --id "$ID")" || exit 1

        UPDATED="$(sql_run <<< "UPDATE incidents SET escalation_acknowledged = 1, resolution = $(sql_text "$RESOLUTION") WHERE id = ${ID}; SELECT changes();")" || exit 1
        if [ "$UPDATED" != "1" ]; then
            echo "No incident with id $ID; nothing resolved" >&2
            exit 1
        fi
        echo "Incident $ID marked as resolved."
        ;;

    correct)
        # Record an operator's verdict when it differs from the agent's (e.g. Leo in the
        # thread: "that was noise"). The agent's own verdict is kept; the KEDB metrics read
        # COALESCE(operator_verdict, verdict).
        ID="" VERDICT="" BY=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --id) ID="$2"; shift 2;;
                --verdict) VERDICT="$2"; shift 2;;
                --by) BY="$2"; shift 2;;
                *) echo "Unknown arg: $1" >&2; exit 1;;
            esac
        done

        if [ -z "$ID" ] || [ -z "$VERDICT" ] || [ -z "$BY" ]; then
            echo "Required: --id, --verdict ($VERDICTS), --by <operator name>" >&2
            exit 1
        fi
        ID="$(sql_int --id "$ID")" || exit 1
        VERDICT="$(one_of --verdict "$VERDICT" "$VERDICTS")" || exit 1

        UPDATED="$(sql_run <<< "UPDATE incidents SET operator_verdict = $(sql_text "$VERDICT"), operator_verdict_by = $(sql_text "$BY"), operator_verdict_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ${ID}; SELECT changes();")" || exit 1
        if [ "$UPDATED" != "1" ]; then
            echo "No incident with id $ID; nothing corrected" >&2
            exit 1
        fi
        echo "Incident $ID: operator verdict $VERDICT (by $BY)."
        ;;

    kedb-stats)
        kedb_stats "$@"
        ;;

    logged)
        # What the channel's sweep for accepted-but-unrecorded alerts compares its pushes with
        # (channels/unrecorded-alerts.ts): one JSON array, oldest first.
        DAYS=7
        if [ "${1:-}" = "--days" ]; then
            if [[ $# -lt 2 ]]; then echo "Invalid --days: a value is required" >&2; exit 1; fi
            DAYS="$2"
        fi
        DAYS="$(sql_int --days "$DAYS")" || exit 1
        if [ ! -f "$DB" ]; then
            echo "No incidents database at $DB; logged reads it and never creates it" >&2
            exit 1
        fi
        sql_run -readonly <<< "SELECT COALESCE(json_group_array(json_object('fingerprint', COALESCE(fingerprint, ''), 'alert_name', alert_name, 'created_at', created_at)), '[]') FROM (SELECT fingerprint, alert_name, created_at FROM incidents WHERE status = 'firing' AND created_at > strftime('${SQL_TS_FORMAT}', 'now', '-${DAYS} days') ORDER BY created_at);"
        ;;

    help|*)
        echo "SRE Agent Incident Memory"
        echo ""
        echo "Commands:"
        echo "  log        Log a new incident (--alert, --severity, --verdict, --action, ...)"
        echo "  mark-escalated  Record a paged incident as escalated (--id, [--escalation-of <fp>])"
        echo "  check      Check history for an alert (--alert, [--cluster], [--days])"
        echo "  fingerprint  Check a fingerprint (--fp)"
        echo "  patterns   Show recurring patterns ([--days])"
        echo "  briefing   Generate startup briefing ([--days])"
        echo "  context    Save investigation context (--fp, --phase, --content, [--author])"
        echo "  timeline   Full investigation timeline (--fp)"
        echo "  resolve    Mark escalation resolved (--id, --resolution)"
        echo "  correct    Record an operator's verdict (--id, --verdict, --by)"
        echo "  logged     Every firing row's fingerprint, alert name and time as JSON ([--days 7]); read-only"
        echo "  kedb-stats KEDB match rate, precision, escalations avoided, loop health ([--days 7], [--json]); read-only"
        echo ""
        echo "log also takes the KEDB fields from the alert's meta: --kedb-id, --kedb-rev,"
        echo "  --kedb-match (exact|family|none), --kedb-predicted-verdict, --kedb-predicted-action,"
        echo "  --corroboration '{\"<check id>\":\"pass|fail|not-run\"}'"
        echo ""
        echo "--action escalated (log) and mark-escalated need a page: a live escalation of the incident's"
        echo "  fingerprint the escalate tool was called for in the last ${ESCALATION_LINK_WINDOW_MIN} min, or --escalation-of"
        echo "  naming a critical escalation posted in that window. Sub-agents log pending_escalation."
        echo ""
        echo "DB location: $DB"
        ;;
esac
