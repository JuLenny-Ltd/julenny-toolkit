#!/usr/bin/env bash
# Shared helper library for the _core collaboration driver.
# Sourced by every numbered script and by run.sh.
#
# This one lib backs BOTH sides of EVERY scenario. The side-specific bits
# (peer label, permission API view, peer collaboration-id field, secret-share
# filename) come from a side profile, _core/sides/data-owner.env or
# _core/sides/data-consumer.env, which this lib sources itself. The scenario
# selects the function/scheme; the function-def then drives encoding,
# eval-key needs, output layout, and result visibility at runtime.
#
# Helpers included: keysetup, encrypt/upload (ciphertext + plaintext file +
# plaintext scalar), rotation-key augmentation, threshold release/decrypt
# dispatch on resultVisibility, collaboration + permission creation,
# function listing.

set -euo pipefail

# The side profile is sourced further down, once the path layout below has given us
# somewhere to look the side up. See "Which side of the collaboration this machine is".

# -------- Path layout --------
# ONE working folder on this machine, shared with the connector. Holds:
#   <your data files>           CSVs and other inputs, flat at the top.
#   signing/                    Ed25519 signing keys (account-scoped, scheme-agnostic).
#                               Reused across every collaboration.
#   collabs/<jointKeyId>/       Per-collaboration state: config.env, keys/,
#                               envelopes/, peer/, function-def.json, etc.
#   CURRENT                     Plain text file holding the joint key id of
#                               the most recently activated collab. Used as
#                               the default when load_session is called by a
#                               numbered script.
#
# There is ONE root, resolved the SAME WAY by the scripts, the connector (the MCP server)
# and the installers, so a collaboration started on one surface can be continued on the
# other without copying key material by hand:
#
#   1. JL_ROOT             - test override; keeps two sides apart on one machine
#   2. JULENNY_WORKDIR     - the folder the user picked at install time (also the
#                            variable the connector has always read)
#   3. the saved setting   - $XDG_CONFIG_HOME/julenny/workdir here; the registry value
#                            HKCU\Software\JuLenny\Toolkit\WorkDir on Windows
#   4. $HOME/julenny-workdir
#
# Your own data files live flat at the top of this folder: the connector accepts plain
# file names only, so that is where it looks for them.
#
# Keep this list in step with mcp/src/tools/lib/paths.ts and scripts/_core/lib.ps1. A
# mismatch does not fail loudly - each surface simply works in a different folder and
# reports that the other one's files are not there.
_jl_settings_file() {
    printf '%s/julenny/workdir' "${XDG_CONFIG_HOME:-$HOME/.config}"
}

_jl_resolve_root() {
    if [[ -n "${JL_ROOT:-}" ]]; then printf '%s' "$JL_ROOT"; return; fi
    if [[ -n "${JULENNY_WORKDIR:-}" ]]; then printf '%s' "$JULENNY_WORKDIR"; return; fi
    local settings saved
    settings="$(_jl_settings_file)"
    if [[ -f "$settings" ]]; then
        # One line of text. Tolerate CRLF, surrounding blanks and a trailing newline:
        # this file is written by a package postinst and edited by hand.
        saved="$(tr -d '\r' < "$settings" | head -n 1 | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if [[ -n "$saved" ]]; then printf '%s' "$saved"; return; fi
    fi
    printf '%s/julenny-workdir' "$HOME"
}

JL_ROOT="$(_jl_resolve_root)"
JL_SIGNING_DIR="$JL_ROOT/signing"
JL_SIGNING_SECRET="$JL_SIGNING_DIR/signing_secret_key.bin"
JL_SIGNING_PUBLIC="$JL_SIGNING_DIR/signing_public_key.bin"
JL_COLLABS_DIR="$JL_ROOT/collabs"
# The API key is account-scoped, like the signing key, not collaboration-scoped. It used
# to live only in each collaboration's config.env, so every new collaboration asked for it
# again AND left another copy of a live key on disk. Remembered here once instead.
JL_ACCOUNT_CONFIG="$JL_ROOT/account.env"
JL_CURRENT_FILE="$JL_ROOT/CURRENT"

# -------- Which side of the collaboration this machine is --------
# The side profile supplies the peer label, the permission API view, the peer
# collaboration-id field and the default secret-share filename.
#
# The caller cannot source it, because a single numbered set of phase scripts serves
# both sides, so the side is resolved here instead, in this order:
#
#   1. JULENNY_OUR_SIDE, exported by the scenario bootstrap and by run.sh.
#   2. The active collaboration's config.env, which records it. This is what keeps a
#      numbered script runnable on its own, the way they are documented to be.
#   3. Nothing. Then say so rather than guess: the wrong side lists the peer's
#      permissions and looks for local files under the other side's names.
#
# This is the DATA role (owner / consumer). Which half of the KEY CEREMONY this machine
# runs is a separate question with a separate answer - see get_platform_keysetup_role.
_jl_side_from_active_config() {
    local jk cfg val
    [[ -f "$JL_CURRENT_FILE" ]] || return 1
    jk="$(tr -d '\r' < "$JL_CURRENT_FILE" | head -n 1)"
    jk="${jk//[[:space:]]/}"
    [[ -n "$jk" ]] || return 1
    cfg="$JL_COLLABS_DIR/$jk/config.env"
    [[ -f "$cfg" ]] || return 1
    val="$(grep -m1 '^JULENNY_OUR_SIDE=' "$cfg" | cut -d= -f2- | tr -d '"' | tr -d "'" | tr -d '[:space:]')"
    [[ -n "$val" ]] || return 1
    printf '%s' "$val"
}

_JL_CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Any labels a scenario set before we got here, recorded so a later profile switch can
# still honour them. The profiles write JL_OUR_LABEL="${JL_OUR_LABEL:-Acme}", so without
# this a switch would keep the FIRST profile's defaults: the side would change and the
# names printed beside it would not.
_JL_SCENARIO_OUR_LABEL="${JL_OUR_LABEL:-}"
_JL_SCENARIO_PEER_LABEL="${JL_PEER_LABEL:-}"

# Which side's profile is currently loaded. Tracked separately from JULENNY_OUR_SIDE,
# which config.env can change under us when a permission runs the other way round.
JL_PROFILE_SIDE=""

_jl_load_side_profile() {
    if [[ -n "$_JL_SCENARIO_OUR_LABEL" ]]; then JL_OUR_LABEL="$_JL_SCENARIO_OUR_LABEL"; else unset JL_OUR_LABEL; fi
    if [[ -n "$_JL_SCENARIO_PEER_LABEL" ]]; then JL_PEER_LABEL="$_JL_SCENARIO_PEER_LABEL"; else unset JL_PEER_LABEL; fi
    # shellcheck source=/dev/null
    source "$_JL_CORE_DIR/sides/$1.env"
    JL_PROFILE_SIDE="$1"
    JL_SIDE_KNOWN=1
}

# NO SIDE YET is a legitimate state, not an error.
#
# On a first run there is no collaboration on this machine and no permission has been
# picked, so nothing can say which side we are. Nothing needs to: the collaboration and
# permission pickers list both directions, and the answer arrives with the permission.
# The operator is never asked which side this is, because picking a permission
# answers it.
#
# In this state the labels are neutral, so no prompt claims to know something it does
# not, and JL_SIDE_KNOWN is 0 so callers can word themselves accordingly. The side
# profile's other values are not needed before a permission exists.
JL_SIDE_KNOWN=0

_jl_load_neutral_side() {
    JL_OUR_LABEL="${_JL_SCENARIO_OUR_LABEL:-you}"
    JL_PEER_LABEL="${_JL_SCENARIO_PEER_LABEL:-the other party}"
    JL_ROLE_LABEL="side not determined yet"
    JL_PEER_ROLE_LABEL="side not determined yet"
    JL_SECRET_SHARE_FILE=""
    JL_DEFAULT_KEYSETUP_ROLE=""
    JL_PERM_VIEW=""
    JL_PEER_COLLAB_FIELD=""
    JULENNY_OUR_SIDE=""
    JL_PROFILE_SIDE=""
    JL_SIDE_KNOWN=0
}

if [[ -z "${JL_PEER_LABEL:-}" ]]; then
    if [[ -z "${JULENNY_OUR_SIDE:-}" ]]; then
        JULENNY_OUR_SIDE="$(_jl_side_from_active_config || true)"
    fi
    case "${JULENNY_OUR_SIDE:-}" in
        data-owner|data-consumer)
            export JULENNY_OUR_SIDE
            _jl_load_side_profile "$JULENNY_OUR_SIDE"
            ;;
        "")
            _jl_load_neutral_side
            ;;
        *)
            echo "JULENNY_OUR_SIDE must be data-owner or data-consumer, got '$JULENNY_OUR_SIDE'" >&2
            exit 2
            ;;
    esac
fi

# Per-collab paths. set_active_joint_key fills these in. They stay empty
# until a specific joint key is chosen (00-init.sh) or resolved at load
# time (load_session -> _jl_active_joint_key).
JL_WORKDIR=""
JL_CONFIG=""
JL_KEYS_DIR=""
JL_ENV_DIR=""
JL_PEER_DIR=""

# -------- pretty output --------
_red()    { printf '\033[31m%s\033[0m' "$*"; }
_green()  { printf '\033[32m%s\033[0m' "$*"; }
_yellow() { printf '\033[33m%s\033[0m' "$*"; }
_blue()   { printf '\033[34m%s\033[0m' "$*"; }
_bold()   { printf '\033[1m%s\033[0m' "$*"; }

# Local time of the machine running the script, prefixed on every log line
# so logs from the two sides can be correlated.
_ts()     { date '+%H:%M:%S'; }
info()    { echo "[$(_ts)] $(_blue '[info]')   $*" >&2; }
success() { echo "[$(_ts)] $(_green '[ok]')    $*" >&2; }
warn()    { echo "[$(_ts)] $(_yellow '[warn]')  $*" >&2; }

# ---- waiting (twins in lib.ps1) ----
# Every wait looks the same: the message once, then one dot per unsuccessful check on a
# single line. Checks are 15 seconds apart and there is no time limit; Ctrl+C stops.
# Call wait_end before printing anything else, so the dot line is finished first.
_JL_WAIT_DOTS=0
wait_start() {
    info "$*"
    info "(Checking every 15 seconds. Ctrl+C stops; running this again picks up where it left off.)"
    _JL_WAIT_DOTS=0
}
wait_dot() {
    if (( _JL_WAIT_DOTS == 0 )); then printf '  ' >&2; fi
    printf '.' >&2
    _JL_WAIT_DOTS=1
}
wait_end() {
    if (( _JL_WAIT_DOTS )); then echo >&2; fi
    _JL_WAIT_DOTS=0
}

# ---- column selection for hash-based matching (twins in lib.ps1) ----
#
# Each party chooses independently: the two files may hold the same fields in DIFFERENT
# positions, so an id can be column 1 here and column 3 there and still match. What both
# sides must agree on is the ORDER of the chosen fields when more than one is picked,
# because they are joined in that order before hashing.
#
# Prints '' for "use the function-def default", which leaves current behaviour alone.
ask_column_choice() {
    local input_name="$1"
    local ans=""
    {
        echo
        echo "  Which columns of this file should be matched on?"
        echo "    ENTER     all columns (default)"
        echo "    1         just column 1"
        echo "    1,3       columns 1 and 3, in that order"
        echo "  Columns are numbered from 1. The other party picks their own columns, so the"
        echo "  same field may sit in a different position on their side. If you pick more than"
        echo "  one, both sides must list the SAME FIELDS IN THE SAME ORDER or nothing will match."
        printf "  Columns for '%s' [all]: " "$input_name"
    } >&2
    read -r ans < /dev/tty || ans=""
    ans="$(echo "$ans" | tr -d '[:space:]')"
    if [[ -z "$ans" || "$ans" == "all" ]]; then echo ""; return 0; fi
    if [[ ! "$ans" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
        warn "  '$ans' is not a column list. Using all columns."
        echo ""; return 0
    fi
    echo "$ans"
}

# Remember the choice so resolve can rehash identically, possibly days later.
#
# Recorded at the ROOT of the working folder, not inside collabs/<jointKeyId>/, because
# the connector shares these two files and does not know the joint key id when it
# uploads. Dataset ids are unique platform-wide, so one file at the top is enough.
#
# EVERY encrypt is recorded, 'all' included. That is what lets recall tell "all columns,
# deliberately" apart from "nothing is known about how this was encrypted": the first can
# be used, the second has to be asked about.
remember_column_choice() {
    local dataset_id="$1" cols="${2:-all}"
    [[ -n "$dataset_id" ]] || return 0
    [[ -n "$cols" ]] || cols="all"
    local f="$JL_ROOT/dataset_columns.json"
    local existing='{}'
    [[ -f "$f" ]] && existing="$(cat "$f")"
    echo "$existing" | jq --arg id "$dataset_id" --arg c "$cols" '. + {($id): $c}'         > "$f.tmp" && mv "$f.tmp" "$f"
    info "Remembered column choice '$cols' for dataset $dataset_id."
}

# Read back what was chosen at encrypt time. Prints '' when nothing was recorded.
recall_column_choice() {
    local dataset_id="$1"
    local f="$JL_ROOT/dataset_columns.json"
    [[ -n "$dataset_id" && -f "$f" ]] || { echo ""; return 0; }
    jq -r --arg id "$dataset_id" '.[$id] // empty' "$f"
}

# Remember which local file a dataset was made from, so a later resolve can find it
# without asking. Shares its location and its shape with the connector, same as the
# column map above.
remember_dataset_csv() {
    local dataset_id="$1" csv_path="$2"
    [[ -n "$dataset_id" && -n "$csv_path" ]] || return 0
    local f="$JL_ROOT/dataset_csv_map.json"
    local existing='{}'
    [[ -f "$f" ]] && existing="$(cat "$f")"
    echo "$existing" | jq --arg id "$dataset_id" --arg p "$csv_path" '. + {($id): $p}' \
        > "$f.tmp" && mv "$f.tmp" "$f"
    info "Mapped dataset $dataset_id -> $csv_path in $f."
}
err()     { echo "[$(_ts)] $(_red '[err]')   $*" >&2; }
die()     { err "$*"; exit 1; }

step()    { echo >&2; echo "$(_bold "==> $*")" >&2; }
wait_msg() {
    echo
    echo "$(_yellow '────────────────────────────────────────────────')"
    echo "$(_yellow "  WAITING ON THE OTHER SIDE (${JL_PEER_LABEL})")"
    echo "$(_yellow '────────────────────────────────────────────────')"
    echo "  $*"
    echo
}

# The SCENARIO this run belongs to: the family of functions that share sample data.
#
# Derived from the function the permission pinned, by dropping the variant suffix:
#
#     joint-record-overlap-count      -> joint-record-overlap
#     rule-based-cross-match-itemized -> rule-based-cross-match
#     federated-average               -> federated-average
#
# Nothing has to be TOLD which scenario it is running. Asking the operator (or a
# per-scenario folder) for it would ask for something the permission already says.
#
# JL_SCENARIO overrides it, for a function whose name falls outside the convention.
# Prints nothing before 00-init has fetched the function definition.
# The cycle marker: which execution THIS permission is currently waiting on.
#
# Keyed by permission, because JL_WORKDIR is the COLLABORATION directory and a
# collaboration holds many permissions. With a single shared marker a brand-new
# permission would read the previous permission's execution id: a fresh permission
# with no executions at all would wait for one belonging to another and fetch its
# result. As the releaser it would be stopped only by a 403 on the partial; as the
# viewer it would combine it and print the previous permission's answer as this
# cycle's result.
jl_exec_marker() {
    echo "$JL_WORKDIR/last_exec_id.$JULENNY_PERMISSION_ID"
}

jl_scenario() {
    if [[ -n "${JL_SCENARIO:-}" ]]; then printf '%s' "$JL_SCENARIO"; return 0; fi
    local fn_def="$JL_WORKDIR/function-def.json" slug=""
    [[ -n "${JL_WORKDIR:-}" && -f "$fn_def" ]] && slug="$(jq -r '.slug // empty' "$fn_def" 2>/dev/null)"
    [[ -n "$slug" ]] || return 0
    slug="${slug%-count}"
    slug="${slug%-itemized}"
    printf '%s' "$slug"
}

# Where this scenario's sample files for THIS side live.
#
#     <workdir>/samples/<scenario>/<data-owner|data-consumer>/
#
# Not in the script tree, for two reasons. A copy there would be a SECOND copy: the
# connector works in the working folder and could not see it, and a stale file in the
# script tree could be run against a fresh one on the other side and return a
# correct-looking 0. And nothing can name the folder up front, because BOTH halves of
# the path - the scenario and the side - are things the permission decides.
#
# JL_DATA_DIR still wins if it is set, which is how a test or an operator with files
# elsewhere points somewhere else.
#
# Prints nothing when either half is still unknown; callers treat that as "no sample
# folder", which is the same as an empty one.
jl_data_dir() {
    if [[ -n "${JL_DATA_DIR:-}" ]]; then printf '%s' "$JL_DATA_DIR"; return 0; fi
    local scenario; scenario="$(jl_scenario)"
    [[ -n "$scenario" ]] || return 0
    case "${JULENNY_OUR_SIDE:-}" in
        data-owner|data-consumer) ;;
        *) return 0 ;;
    esac
    printf '%s/samples/%s/%s' "$JL_ROOT" "$scenario" "$JULENNY_OUR_SIDE"
}

# Offer the scenario's sample files for one-key selection, with 'o' for a free-text
# path. Echoes the chosen path on stdout (all UI goes to stderr, so it is safe in
# command substitution). Usage:
#   file="$(pick_data_file "Prompt text" [default_path])"
pick_data_file() {
    local prompt_text="$1" default_path="${2:-}"
    local data_dir; data_dir="$(jl_data_dir)"
    local files=() f
    if [[ -n "$data_dir" && -d "$data_dir" ]]; then
        while IFS= read -r f; do files+=("$f"); done \
            < <(find "$data_dir" -maxdepth 1 -type f | sort)
    fi
    local n=${#files[@]} i choice
    if (( n > 0 )); then
        info "Files available in $data_dir:"
        for ((i = 0; i < n; i++)); do
            printf "  [%d] %s\n" "$((i + 1))" "$(basename "${files[$i]}")" >&2
        done
        echo "  o) Other (type a path)" >&2
        while true; do
            prompt_for choice "$prompt_text (1-$n, or o)" "1"
            if [[ "${choice,,}" == "o" ]]; then break; fi
            if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= n )); then
                echo "${files[$((choice - 1))]}"
                return 0
            fi
            warn "Invalid choice: '$choice' (must be 1-$n or 'o'). Try again."
        done
    fi
    local p
    prompt_for p "$prompt_text" "$default_path"
    [[ -f "$p" ]] || die "File not found: $p"
    echo "$p"
}

# -------- session config / collab workdir --------

# Echo the joint key id of the currently active collab. Resolution order:
#   1. $JL_ROOT/CURRENT (written by set_active_joint_key)
#   2. most-recently-modified subdir under $JL_COLLABS_DIR
# Echoes nothing (and returns 0) if no collab workdir exists yet.
_jl_active_joint_key() {
    if [[ -f "$JL_CURRENT_FILE" ]]; then
        cat "$JL_CURRENT_FILE"
        return 0
    fi
    if [[ -d "$JL_COLLABS_DIR" ]]; then
        find "$JL_COLLABS_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' 2>/dev/null \
            | sort -rn | head -1 | awk '{print $2}'
    fi
}

# List known local collabs (one joint key id per line, newest first).
_jl_list_local_collabs() {
    [[ -d "$JL_COLLABS_DIR" ]] || return 0
    find "$JL_COLLABS_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' 2>/dev/null \
        | sort -rn | awk '{print $2}'
}

# Set the active joint key. Resolves all derived path variables and ensures
# the per-collab directory layout exists. Also writes $JL_CURRENT_FILE so
# later runs (numbered scripts, run.sh) can find this collab by default.
set_active_joint_key() {
    local jk="$1"
    [[ -n "$jk" ]] || die "set_active_joint_key: empty joint key id"
    JL_WORKDIR="$JL_COLLABS_DIR/$jk"
    JL_CONFIG="$JL_WORKDIR/config.env"
    JL_KEYS_DIR="$JL_WORKDIR/keys"
    JL_ENV_DIR="$JL_WORKDIR/envelopes"
    JL_PEER_DIR="$JL_WORKDIR/peer"
    mkdir -p "$JL_SIGNING_DIR" "$JL_WORKDIR" "$JL_KEYS_DIR" "$JL_ENV_DIR" "$JL_PEER_DIR"
    chmod 700 "$JL_ROOT"
    echo "$jk" > "$JL_CURRENT_FILE"
}

# Detect a pre-refactor (legacy) workdir laid out as
#     $JL_ROOT/{config.env, keys/, envelopes/, peer/, signing_*.bin}
# and migrate to the new layout. Signing keys move into $JL_SIGNING_DIR (they
# are scheme-agnostic and reusable across collabs). Everything else is parked
# under $JL_ROOT.legacy.<timestamp>/ because we cannot reliably tell which
# joint key the old keys/ subdir belonged to (the legacy layout had no
# manifest). The user can later move that legacy/ content into the correct
# collabs/<jointKeyId>/ once they know the id.
migrate_legacy_workdir_if_needed() {
    if [[ -f "$JL_ROOT/config.env" && ! -d "$JL_SIGNING_DIR" ]]; then
        step "Migrating legacy workdir to per-collab layout"
        mkdir -p "$JL_SIGNING_DIR"
        for f in signing_secret_key.bin signing_public_key.bin; do
            [[ -f "$JL_ROOT/$f" ]] && mv "$JL_ROOT/$f" "$JL_SIGNING_DIR/"
        done
        local legacy="$JL_ROOT.legacy.$(date +%s)"
        mkdir -p "$legacy"
        for entry in "$JL_ROOT"/*; do
            local base; base="$(basename "$entry")"
            case "$base" in signing|collabs|CURRENT) ;; *) mv "$entry" "$legacy/" ;; esac
        done
        info "Legacy state parked at $legacy"
        info "Signing keys kept at $JL_SIGNING_DIR/ (reusable across collabs)"
        info "Per-collab state will now live under $JL_COLLABS_DIR/<jointKeyId>/"
        echo >&2
        warn "If $legacy/keys/ holds FHE keysetup material for a prior collaboration,"
        warn "you can recover it by identifying that collaboration's joint key id and"
        warn "running:"
        warn "    jk=<jointKeyId>"
        warn "    mkdir -p $JL_COLLABS_DIR/\$jk"
        warn "    mv $legacy/keys $legacy/envelopes $legacy/peer \\"
        warn "       $legacy/config.env $legacy/function-def.json \\"
        warn "       $JL_COLLABS_DIR/\$jk/  2>/dev/null"
        echo >&2
    fi
}

load_session() {
    # If no joint key is active yet (e.g. a numbered script was launched
    # directly), resolve from $JL_CURRENT_FILE or the most-recent collab.
    if [[ -z "$JL_CONFIG" ]]; then
        local jk; jk="$(_jl_active_joint_key)"
        [[ -n "$jk" ]] || die "No active collab found under $JL_COLLABS_DIR. Run 00-init.sh first."
        set_active_joint_key "$jk"
    fi
    [[ -f "$JL_CONFIG" ]] || die "No session config at $JL_CONFIG. Run 00-init.sh first."
    # shellcheck disable=SC1090
    source "$JL_CONFIG"

    : "${JULENNY_API_KEY:?config.env missing JULENNY_API_KEY}"
    : "${JULENNY_API_BASE:?config.env missing JULENNY_API_BASE}"
    : "${JULENNY_PROJECT_ID:?config.env missing JULENNY_PROJECT_ID}"
    : "${JULENNY_PERMISSION_ID:?config.env missing JULENNY_PERMISSION_ID}"
    : "${JULENNY_SIGNING_SECRET:?config.env missing JULENNY_SIGNING_SECRET}"

    # config.env records the DATA role the platform reported for this permission, which
    # 00-init resolved. It wins over the side we were started as: a permission created
    # in the other direction inside this collaboration legitimately runs the other way
    # round, and the profile has to follow it or the peer label, the permission view and
    # the function-input role all describe the wrong party.
    if [[ -n "${JULENNY_OUR_SIDE:-}" && "$JULENNY_OUR_SIDE" != "$JL_PROFILE_SIDE" ]]; then
        _jl_load_side_profile "$JULENNY_OUR_SIDE"
    fi

    # The FHE secret share is named after the KEYSETUP role, not the data role.
    #
    # The side profile sets a default filename, but it is a DATA-role profile and the two
    # roles can disagree: a permission can be created in either direction inside one
    # collaboration, so the data owner is not always the keysetup lead. Taking the name from
    # the side profile means a reversed permission looks for the wrong file - and a missing
    # file is the LUCKY outcome, because with both names present it would partial-decrypt
    # with the wrong role and return a silently wrong answer.
    #
    # JULENNY_ROLE comes from config.env, written by 00-init from what the platform reports.
    # When it is absent the side profile's default stands, which is the old behaviour and is
    # correct for every collaboration where the two roles agree.
    if [[ -n "${JULENNY_ROLE:-}" ]]; then
        local _share_for_role
        _share_for_role="$(secret_share_filename_for_role "$JULENNY_ROLE")"
        [[ -n "$_share_for_role" ]] && JL_SECRET_SHARE_FILE="$_share_for_role"
    fi

    mkdir -p "$JL_KEYS_DIR" "$JL_ENV_DIR" "$JL_PEER_DIR"
}

# -------- account-scoped API key and platform --------
# account.env remembers this working folder's API key AND the platform that issued it.
# A key belongs to one platform, so the two are kept together: with only the key saved,
# a folder used with any other platform fell back to https://julenny.net on every new
# setup and sent its key to the wrong place.
#
# Values are read line by line, never sourced: sourcing would overwrite a
# JULENNY_API_BASE the operator exported on purpose.
_account_value() {   # _account_value NAME -> the saved value, or nothing
    [[ -f "$JL_ACCOUNT_CONFIG" ]] || return 0
    tr -d '\r' < "$JL_ACCOUNT_CONFIG" \
        | sed -n "s/^[[:space:]]*$1=\"\{0,1\}\([^\"]*\)\"\{0,1\}[[:space:]]*\$/\1/p" | tail -n 1
}

# Read the remembered key, if there is one. Returns non-zero when there is nothing to
# read, so the caller falls through to prompting.
load_account_key() {
    JULENNY_API_KEY="$(_account_value JULENNY_API_KEY)"
    [[ -n "$JULENNY_API_KEY" ]]
}

# The platform this working folder remembers, or nothing.
saved_account_base() { _account_value JULENNY_API_BASE; }

# The one platform this folder's existing collaborations use, or nothing when there are
# none or they disagree. Lets a folder set up before the platform was remembered work
# out its own instead of assuming the default.
collab_platform_of_folder() {
    local bases
    # `|| true`: a new folder has no collaborations, and under pipefail the failed cat
    # would end the whole setup.
    bases="$( { cat "$JL_COLLABS_DIR"/*/config.env 2>/dev/null || true; } | tr -d '\r' \
        | sed -n 's/^[[:space:]]*JULENNY_API_BASE="\{0,1\}\([^"]*\)"\{0,1\}[[:space:]]*$/\1/p' | sort -u)"
    [[ -n "$bases" && "$(printf '%s\n' "$bases" | wc -l)" -eq 1 ]] && printf '%s' "$bases"
    return 0
}

# Remember the key and its platform together. Written 0600 BEFORE the secret goes in, so
# it is never briefly world-readable on a default umask.
save_account_key() {
    mkdir -p "$JL_ROOT"
    : > "$JL_ACCOUNT_CONFIG"
    chmod 600 "$JL_ACCOUNT_CONFIG" 2>/dev/null || true
    printf '# JuLenny account-scoped settings: the API key and the platform it belongs to. Delete this file to be asked again.\n' > "$JL_ACCOUNT_CONFIG"
    printf 'JULENNY_API_KEY="%s"\n' "$JULENNY_API_KEY" >> "$JL_ACCOUNT_CONFIG"
    printf 'JULENNY_API_BASE="%s"\n' "$JULENNY_API_BASE" >> "$JL_ACCOUNT_CONFIG"
    info "Remembered for future runs: $JL_ACCOUNT_CONFIG (delete it to be asked again)"
}

# -------- curl wrapper --------
curl_jl() {
    # Usage: curl_jl <method> <path> [extra curl args...]
    #
    # Checks the HTTP status. Without this a rejected key returns an error BODY with a
    # 401, callers pipe it through `jq '.projects // []'`, and the operator is told "no
    # collaborations found" - sent to look for a missing invitation when the real problem
    # is the key. A dev key pasted into a prod run reads exactly like an empty account.
    #
    # With JL_CURL_REFUSAL_BODY=1 nothing here exits. A 401/403/404 comes back as
    # {"error": "..."}, with the platform's own sentence when it gave one; a 5xx prints
    # its message and returns 1, as does a curl that could not reach the platform.
    # Inside a command substitution `die` exits the subshell before an `|| echo ...`
    # fallback can run, so the assignment fails and `set -e` ends the script with the
    # reason lost. Callers that handle refusals or fall back use this mode.
    local method="$1"; shift
    local path="$1"; shift
    local out status body nl msg
    nl=$'\n'
    # The -w format is expanded by curl itself, so the backslash stays inside single
    # quotes and bash never interprets it. Kept on one line: continuations here were
    # once mangled into literal "\n" arguments, and curl tried to resolve a host called "n".
    out="$(curl -sS -w '\n%{http_code}' -X "$method" -H "x-api-key: $JULENNY_API_KEY" "$@" "$JULENNY_API_BASE$path")" || return 1
    status="${out##*"$nl"}"
    body="${out%"$nl"*}"
    case "$status" in
        401) msg="The platform rejected this API key (401) at $JULENNY_API_BASE.
     The key is wrong, inactive, or belongs to a different environment.
     A dev key used against prod fails exactly this way." ;;
        403) msg="This API key is not allowed to $method $path (403).
     Its permission group, or the role of the user who created it, is too narrow." ;;
        404) msg="$method $path was not found on $JULENNY_API_BASE (404)." ;;
        5??) msg="The platform returned $status for $method $path. Body: ${body:0:200}" ;;
        *)   printf '%s' "$body"; return 0 ;;
    esac
    [[ "${JL_CURL_REFUSAL_BODY:-}" == 1 ]] || die "$msg"
    if [[ "$status" == 5?? ]]; then err "$msg"; return 1; fi
    # A 401 is always about the key, so it keeps this explanation. A 403/404 from a
    # route that explains itself (an expired permission, a function that is not
    # active) keeps the platform's sentence.
    if [[ "$status" != 401 ]] && printf '%s' "$body" | jq -e '.error | strings' > /dev/null 2>&1; then
        printf '%s' "$body"
    else
        jq -n --arg m "$msg" '{error: $m}'
    fi
}

# -------- platform interactions --------
get_keysetup_state() {
    curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID/keysetup"
}

# This machine's own key-setup rounds already on the platform, one number per line. The
# contributions are keyed by collaboration: the lead's is named, and "main" is the other one.
my_published_rounds() {
    get_keysetup_state | jq -r '
        (.keysetupLeadCollaborationId) as $lead
        | (if .yourKeysetupRole == "lead" then $lead
           else ([(.contributions // {}) | keys[] | select(. != $lead)][0]) end) as $me
        | if $me == null then empty else ((.contributions[$me] // [])[]) end'
}

# Usage: round_published <round>
round_published() { my_published_rounds | grep -qx "$1"; }

# True, and says so, when this machine already published <round> and still holds the file it
# was made from. A re-run after a crash must KEEP such a round, not make it again: the relin
# and sum rounds carry fresh randomness, the other side may already have built on the
# published one, and later steps combine from the local file. Making it again would leave
# the two sides with keys that do not fit together.
# Usage: kept_round <round> <message-type> <local-file>
kept_round() {
    local round="$1" type="$2" file="$3"
    [[ -f "$file" ]] || return 1
    round_published "$round" || return 1
    info "Round $round ($type) is already on the platform; keeping it."
}

# Result-visibility helpers (0.5.5).
#
# Every permission has a resultVisibility field telling the platform which
# side ultimately decrypts the plaintext answer: "dataConsumer" (default,
# Beta sees the answer) or "dataOwner" (Acme sees the answer). Both modes
# use threshold decryption; the difference is who plays the "viewer" role
# (downloads the encrypted result + peer's partial decryption, runs the
# final combine) vs the "releaser" role (downloads the encrypted result,
# produces and uploads a single-party partial, never sees plaintext).
#
# Mode "both" exists in the platform plan but is deferred (needs transport-
# key infrastructure for blind-relay between parties).

# Echo the resultVisibility for the current permission. Prefers the value
# cached in $JULENNY_RESULT_VISIBILITY (set at 00-init time); falls back to
# fetching from /api/fhe-permissions/{id} on demand; defaults to
# "dataConsumer" for old permissions that pre-date this field.
get_result_visibility() {
    if [[ -n "${JULENNY_RESULT_VISIBILITY:-}" ]]; then
        echo "$JULENNY_RESULT_VISIBILITY"
        return 0
    fi
    local resp; resp="$(fetch_permission "$JULENNY_PERMISSION_ID" 2>/dev/null || echo '{}')"
    local rv; rv="$(echo "$resp" | jq -r '.resultVisibility // "dataConsumer"')"
    echo "$rv"
}

# A or B: the side whose table an itemized large-dataset result comes back in, which is the
# side that sees the result. The function's first record input is side A, the second side B.
# Settled by the permission, so the scripts work it out and never ask.
viewer_party_tag() {
    local vis role idx
    vis="$(get_result_visibility)"
    case "$vis" in
        dataOwner)    role="dataOwner" ;;
        dataConsumer) role="queryAnalyst" ;;
        *) die "This permission names no side to see the result ('$vis')." ;;
    esac
    idx="$(jq -r --arg r "$role" \
        '[.inputs[] | select(.schema == "signature-table") | .role] | to_entries
         | map(select(.value == $r)) | .[0].key // empty' \
        "$JL_WORKDIR/function-def.json")"
    case "$idx" in
        0) echo A ;;
        1) echo B ;;
        *) die "Cannot tell which side sees the result of this permission." ;;
    esac
}

# Returns 0 if this side is the viewer (does final combine, sees plaintext).
am_i_viewer() {
    local viewer; viewer="$(get_result_visibility)"
    case "$JULENNY_OUR_SIDE" in
        data-owner)    [[ "$viewer" == "dataOwner"    ]] ;;
        data-consumer) [[ "$viewer" == "dataConsumer" ]] ;;
        *) die "am_i_viewer: unknown JULENNY_OUR_SIDE '$JULENNY_OUR_SIDE'" ;;
    esac
}

# Returns 0 if this side is the releaser (partial-decrypts + uploads, never
# sees plaintext). Inverse of am_i_viewer.
am_i_releaser() {
    ! am_i_viewer
}


# Re-fetch the function-def from the platform and overwrite the local cache.
# Function-defs are mutable per (slug, version) - the platform owner can
# update fields like requiredEvalKeys or input lists without bumping the
# version. Calling this at the top of every ./run.sh ensures phases that
# read function-def.json see what the platform actually serves NOW, not
# what was cached at 00-init time. Safe to call when offline: warns and
# preserves the cached copy.
refresh_function_def() {
    local fn_def="${1:-$JL_WORKDIR/function-def.json}"
    local slug version

    # Prefer the cached copy for slug/version, but do NOT depend on it. The cache can be
    # absent (first run after a session was moved) or unreadable (a truncated write, or a
    # bad response written straight to disk). Were it the only source, a missing or corrupt
    # file would be unrecoverable: this function would bail out, callers would see a
    # definition with no inputs, and the run would report "nothing to upload" and wait
    # forever on inputs it had silently skipped. The permission always knows which
    # function it is for, so fall back to that.
    if [[ -f "$fn_def" ]]; then
        slug="$(jq -r '.slug // empty' "$fn_def" 2>/dev/null)"
        version="$(jq -r '.version // empty' "$fn_def" 2>/dev/null)"
    fi

    if [[ -z "$slug" || -z "$version" ]]; then
        if [[ -z "${JULENNY_PERMISSION_ID:-}" ]]; then
            warn "No cached function-def and no permission id; cannot refresh."
            return 0
        fi
        info "Function-def cache is missing or unreadable; recovering from the permission..."
        local perm
        perm="$(curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID" 2>/dev/null)" || {
            warn "Could not read permission $JULENNY_PERMISSION_ID to recover the function-def."
            return 0
        }
        slug="$(echo "$perm" | jq -r '.fheFunction // .functionSlug // empty' 2>/dev/null)"
        version="$(echo "$perm" | jq -r '.functionVersion // empty' 2>/dev/null)"
        if [[ -z "$slug" || -z "$version" ]]; then
            warn "Permission $JULENNY_PERMISSION_ID did not name a function; cannot refresh."
            return 0
        fi
    fi

    local resp
    resp="$(curl_jl GET "/api/functions/$slug/$version/definition" 2>/dev/null)" || {
        warn "Could not refresh function-def for $slug v$version. Keeping cached copy."
        return 0
    }
    if echo "$resp" | jq -e '.error' > /dev/null 2>&1; then
        warn "Platform returned error refreshing $slug v$version: $(echo "$resp" | jq -r '.error')"
        warn "Keeping cached copy at $fn_def."
        return 0
    fi
    if ! echo "$resp" | jq -e '.slug and .version and .inputs' > /dev/null 2>&1; then
        warn "Platform response for $slug v$version doesn't look like a function-def. Keeping cached copy."
        return 0
    fi
    mkdir -p "$(dirname "$fn_def")"
    echo "$resp" > "$fn_def.tmp" && mv "$fn_def.tmp" "$fn_def"
    info "Refreshed function-def for $slug v$version."
}

get_peer_messages() {
    # The platform resolves "peer" from the grant + our auth; no peer id needed.
    curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID/keysetup/messages?from=peer"
}

download_peer_share() {
    local msg_type="$1"
    local out_path="$2"
    local resp; resp="$(get_peer_messages)"
    local msg
    msg="$(echo "$resp" \
        | jq -c --arg t "$msg_type" '[.messages[]? | select(.messageType == $t)] | .[0]')"
    [[ -n "$msg" && "$msg" != "null" ]] \
        || die "${JL_PEER_LABEL} has not yet submitted a '$msg_type' share. Tell them to run the previous step."

    local payload_b64 download_url
    payload_b64="$(echo "$msg" | jq -r '.payloadB64 // empty')"
    download_url="$(echo "$msg" | jq -r '.downloadUrl // empty')"

    if [[ -n "$payload_b64" ]]; then
        echo "$payload_b64" | base64 -d > "$out_path"
        success "Downloaded peer's $msg_type → $out_path (inline)"
    elif [[ -n "$download_url" ]]; then
        info "Downloading peer's $msg_type from object storage..."
        curl -sS -o "$out_path" "$download_url" \
            || die "object storage download failed for $msg_type"
        [[ -s "$out_path" ]] || die "Downloaded file is empty"
        success "Downloaded peer's $msg_type → $out_path ($(stat -c%s "$out_path") bytes, via object storage)"
    else
        die "Peer's '$msg_type' message has neither payloadB64 nor downloadUrl: $msg"
    fi
}

wait_for_peer_share() {
    local msg_type="$1"
    wait_start "Waiting for ${JL_PEER_LABEL} to submit '$msg_type'..."
    while true; do
        local resp; resp="$(get_peer_messages 2>/dev/null || echo '{}')"
        if echo "$resp" | jq -e --arg t "$msg_type" '.messages[]? | select(.messageType == $t)' > /dev/null 2>&1; then
            wait_end
            success "${JL_PEER_LABEL} submitted '$msg_type'."
            return 0
        fi
        wait_dot
        sleep 15
    done
}

JL_INLINE_THRESHOLD_BYTES="${JL_INLINE_THRESHOLD_BYTES:-$((15 * 1024 * 1024))}"

# The signed URL is bound to a size: the platform signs it with an
# x-goog-content-length-range of exactly declaredBytes, and the PUT has to send the same
# header or object storage refuses it. So the size goes with the request, and the PUT
# below derives the header from the same file rather than parsing it back out.
request_upload_url() {
    local round="$1"
    local declared_bytes="$2"
    local resp
    resp="$(curl_jl POST "/api/fhe-permissions/$JULENNY_PERMISSION_ID/keysetup/messages/upload-url" \
        -H "Content-Type: application/json" \
        --data-binary "$(jq -n --argjson r "$round" --argjson b "$declared_bytes" '{round: $r, declaredBytes: $b}')")"

    local url key
    url="$(echo "$resp" | jq -r '.uploadUrl // empty')"
    key="$(echo "$resp" | jq -r '.objectKey // empty')"
    [[ -n "$url" && -n "$key" ]] \
        || die "Failed to obtain upload URL for round $round: $resp"
    echo "${url}|${key}"
}

wrap_and_upload() {
    local bin_path="$1"
    local round="$2"
    local msg_type="$3"

    local json_path="$JL_ENV_DIR/${msg_type}.json"
    local size_bytes; size_bytes="$(stat -c%s "$bin_path")"

    if (( size_bytes < JL_INLINE_THRESHOLD_BYTES )); then
        info "Wrapping $msg_type (round $round, inline, ${size_bytes} bytes)"
        julenny-toolkit crypto wrap-envelope \
            --payload "$bin_path" \
            --secret-key "$JULENNY_SIGNING_SECRET" \
            --output "$json_path" \
            --permission-id "$JULENNY_PERMISSION_ID" \
            --round "$round" \
            --message-type "$msg_type" \
            > /dev/null
    else
        info "Wrapping $msg_type (round $round, object storage-mediated, ${size_bytes} bytes)"

        local url_and_key url object_key
        url_and_key="$(request_upload_url "$round" "$size_bytes")"
        url="${url_and_key%|*}"
        object_key="${url_and_key#*|}"

        info "  Uploading payload to object storage ($object_key)..."
        local put_code
        put_code="$(curl -sS -o /dev/null -w '%{http_code}' \
            -X PUT "$url" \
            -H "Content-Type: application/octet-stream" \
            -H "x-goog-content-length-range: 0,${size_bytes}" \
            --upload-file "$bin_path")"
        [[ "$put_code" == "200" || "$put_code" == "204" ]] \
            || die "object storage PUT returned HTTP $put_code (403 here means the ${size_bytes}-byte size bound the URL was signed with does not match what was sent)"
        success "  Uploaded to object storage"

        # Sign a digest of the payload alongside the reference. The platform keeps it and
        # serves it in the key manifest, which is how a client later tells a stale local
        # key from a current one - the check that was missing when both sides spent days
        # computing with rotation keys built from an outdated index set.
        local payload_sha
        payload_sha="$(sha256sum "$bin_path" | cut -d' ' -f1)"

        julenny-toolkit crypto wrap-envelope \
            --object-key "$object_key" \
            --size-bytes "$size_bytes" \
            --sha256 "$payload_sha" \
            --secret-key "$JULENNY_SIGNING_SECRET" \
            --output "$json_path" \
            --permission-id "$JULENNY_PERMISSION_ID" \
            --round "$round" \
            --message-type "$msg_type" \
            > /dev/null
    fi

    info "Posting envelope to /keysetup/messages..."
    local resp
    resp="$(curl_jl POST "/api/fhe-permissions/$JULENNY_PERMISSION_ID/keysetup/messages" \
            -H "Content-Type: application/json" \
            --data-binary "@$json_path")"

    if echo "$resp" | jq -e '.message' > /dev/null 2>&1; then
        success "Uploaded $msg_type: $(echo "$resp" | jq -r '.message')"
    elif echo "$resp" | jq -r '.error // ""' | grep -qiE "in state .?complete|already complete|cannot accept messages"; then
        info "$msg_type not needed: keysetup already complete ($(echo "$resp" | jq -r '.error'))."
    else
        err "Upload of $msg_type failed: $resp"
        return 1
    fi
}

# Where the interactive prompts read from. The controlling terminal when there
# is one, otherwise stdin so a piped run still works. The numbered phase scripts
# are subprocesses of run.sh and inherit whatever stdin the driver had; when
# that is not the keyboard, a plain `read` returns nothing and, under
# `set -euo pipefail`, takes the whole run down with no message on screen.
if [[ -r /dev/tty ]]; then JL_TTY="/dev/tty"; else JL_TTY="/dev/stdin"; fi

prompt_for() {
    local var_name="$1"
    local prompt_text="$2"
    local default_val="${3:-}"
    local value=""

    # `|| true`: end-of-input must surface as an empty answer we can report on,
    # never as a silent set -e exit.
    if [[ -n "$default_val" ]]; then
        read -r -p "$prompt_text [$default_val]: " value < "$JL_TTY" || true
        value="${value:-$default_val}"
    else
        read -r -p "$prompt_text: " value < "$JL_TTY" || true
    fi
    eval "$var_name=\"\$value\""
}

prompt_secret() {
    local var_name="$1"
    local prompt_text="$2"
    local value=""
    # Say up front that nothing will appear. A silent prompt with no echo and no
    # confirmation looks like a frozen terminal, and the operator cannot tell
    # whether a paste registered.
    # Echo an asterisk per character rather than using `read -s`, which shows nothing at
    # all: with a silent prompt the operator cannot tell whether a paste registered, and a
    # terminal that swallowed it looks identical to one that took it. Windows already shows
    # asterisks; this matches.
    printf '%s: ' "$prompt_text" >&2
    local ch
    while IFS= read -r -s -n 1 ch < "$JL_TTY"; do
        [[ -z "$ch" ]] && break                 # Enter
        if [[ "$ch" == $'\177' || "$ch" == $'\b' ]]; then
            if [[ -n "$value" ]]; then
                value="${value%?}"
                printf '\b \b' >&2
            fi
        else
            value+="$ch"
            printf '*' >&2
        fi
    done
    echo >&2
    # Terminals differ in what they append to a paste. A trailing carriage
    # return or space would leave the value looking correct while failing the
    # sk_live_ prefix check, so trim before reporting or validating.
    value="${value//$'\r'/}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    # Confirm receipt without revealing the value: length, plus the first few
    # characters when it looks like an API key, so a mis-paste is obvious.
    if [[ -z "$value" ]]; then
        warn "Nothing received. If you pasted, the terminal may not have accepted it - try again."
    elif [[ "$value" == sk_live_* ]]; then
        success "Received ${#value} characters, starting 'sk_live_'."
    else
        info "Received ${#value} characters."
    fi
    eval "$var_name=\"\$value\""
}

# -------- platform-state helpers --------
# Every permission this account holds in a collaboration, whichever direction it runs.
#
# The platform's list endpoint is one-sided: view=granted returns the permissions where
# this company is the data owner, view=received the ones where it is the consumer. A
# collaboration can hold both, so anything that asks "what is in this collaboration"
# has to ask twice. Asking once is what made a permission created in the other
# direction invisible - it could be created and then never selected again.
#
# Deduped by id: the two views are disjoint today, but a permission appearing in both
# would otherwise be listed twice.
list_all_my_permissions() {
    local granted received
    # `|| return 1`: a failed fetch must not reach jq as an empty reply.
    granted="$(curl_jl GET "/api/fhe-permissions?status=active&view=granted"  | jq '[.permissions[]?]')" || return 1
    received="$(curl_jl GET "/api/fhe-permissions?status=active&view=received" | jq '[.permissions[]?]')" || return 1
    jq -n --argjson a "$granted" --argjson b "$received" \
        '($a + $b) | unique_by(.id)'
}

# A large-dataset permission's size in the words the pickers use ("up to 16K records", plus
# ", not confirmed yet" while it is only proposed), or nothing for every other function.
# Never fails: a header line is not worth stopping a run for. Twin in lib.ps1.
permission_size_text() {
    local perm_id="${1:-${JULENNY_PERMISSION_ID:-}}"
    [[ -n "$perm_id" ]] || return 0
    (list_all_my_permissions 2>/dev/null || true) | jq -r --arg id "$perm_id" '.[]? | select(.id == $id) | .datasetSize
        | if . then "up to \(.size) records" + (if .status == "confirmed" then "" else ", not confirmed yet" end) else empty end' \
        2>/dev/null || true
}

fetch_permission() {
    local perm_id="${1:-$JULENNY_PERMISSION_ID}"
    local doc
    # Both views: a permission running in the other direction is still ours to read,
    # and which view holds it is exactly what the caller should not have to know.
    doc="$(list_all_my_permissions | jq --arg id "$perm_id" '.[] | select(.id == $id)')"
    [[ -n "$doc" ]] \
        || die "Permission $perm_id is not among this account's active permissions."
    echo "$doc"
}

fetch_permission_state() {
    local perm_id="${1:-$JULENNY_PERMISSION_ID}"
    local resp
    resp="$(fetch_permission "$perm_id")"
    local state
    state="$(echo "$resp" | jq -r '.keysetupState // empty')"
    [[ -n "$state" ]] || die "Could not fetch keysetupState for permission $perm_id. Response: $resp"
    echo "$state"
}

list_collaborations() {
    local resp perms
    # `|| return 1` on both fetches: a failed one must not reach jq as an empty reply.
    resp="$(curl_jl GET "/api/fhe-projects")" || return 1
    # The project docs carry NO permission count (the platform never sets
    # one, so reading it would print "null permission(s)"). Derive it from
    # the active-permissions list, grouped by jointKeyId.
    #
    # Counting BOTH directions: a collaboration holding only permissions that run the
    # other way round is not an empty collaboration, and counting one view made it
    # look like one.
    perms="$(list_all_my_permissions)" || return 1
    echo "$resp" | jq --argjson perms "$perms" '
        (.projects // []) | map(. as $p | $p + {
            permissionCount: ([$perms[] | select((.jointKeyId // "none") == ($p.jointKeyId // "-"))] | length)
        })'
}

# Every permission under one joint key, in BOTH directions.
#
# This is what the permission picker lists, so listing one view meant a permission
# created in the other direction could never be picked - which is the whole of the
# reversed-permission case.
list_permissions_for_joint_key() {
    local jk_id="$1"
    list_all_my_permissions | jq --arg jk "$jk_id" '[.[] | select(.jointKeyId == $jk)]'
}

# Datasets for ONE function input, not every dataset in the collaboration.
#
# Without the narrowing the prompt for 'rule_pairs' offered model weights, negotiation
# matrices and two dozen unrelated indicator files, because nothing recorded what a dataset
# was for. Uploads now carry the input name; the platform filters on it and keeps untagged
# older datasets, judging those on kind alone.
my_datasets_in_project() {
    local perm_id="${1:-$JULENNY_PERMISSION_ID}"
    local input_name="${2:-}"
    local kind="${3:-}"
    local qs=""
    [[ -n "$input_name" ]] && qs="?inputName=$input_name"
    if [[ -n "$kind" ]]; then
        [[ -n "$qs" ]] && qs="$qs&kind=$kind" || qs="?kind=$kind"
    fi
    local resp
    resp="$(curl_jl GET "/api/fhe-permissions/$perm_id/datasets$qs")"
    echo "$resp" | jq '[.datasets[]? | select(.isYours == true)]'
}

# ============================================================
# NEW (rule-based-cross-match): collaboration + permission creation via API
# ============================================================

# List ALL available functions on the platform, optionally filtered by scheme.
# Usage:
#   list_functions                -> all functions
#   list_functions_by_scheme BFV  -> only BFV functions
#   list_functions_by_scheme CKKS -> only CKKS functions
list_functions() {
    local resp
    resp="$(curl_jl GET "/api/functions")"
    echo "$resp" | jq '.functions // []'
}

list_functions_by_scheme() {
    local scheme="$1"
    list_functions | jq --arg s "$scheme" '[.[] | select((.scheme // "") == $s)]'
}

# Create a new collaboration (project). The platform returns the new
# project's id and (initially) no jointKey — the key gets attached when
# the first permission under the project is created.
# Usage: create_collaboration <partner collaboration id> <name> [description]
# Returns the project id on stdout.
create_collaboration() {
    local partner_id="$1"
    local name="$2"
    local description="${3:-Created from the JuLenny scripts.}"

    local body
    body="$(jq -n \
        --arg partner "$partner_id" \
        --arg name    "$name" \
        --arg desc    "$description" \
        '{partnerCompanyId: $partner, name: $name, description: $desc}')"

    local resp
    resp="$(curl_jl POST "/api/fhe-projects" \
        -H "Content-Type: application/json" \
        --data-binary "$body")"

    if echo "$resp" | jq -e '.error' > /dev/null 2>&1; then
        err "POST /api/fhe-projects failed:"
        echo "$resp" | jq . >&2
        return 1
    fi

    local pid
    pid="$(echo "$resp" | jq -r '.project.id // .id // empty')"
    [[ -n "$pid" ]] \
        || { err "Project creation succeeded but no id returned: $resp"; return 1; }
    echo "$pid"
}

# Create a permission under an existing project.
# The dataset sizes a large-dataset permission can be made for, smallest first. The same ids
# as the toolkit's own table (core/src/psi/size_class.cpp) and the platform's; the platform
# refuses any other, so a drift here fails loudly.
JL_PSI_SIZE_CLASSES=(1K 2K 4K 8K 16K 32K 64K)

# Exit 0 for a large-dataset function: one whose inputs are encoded as signature tables.
# Usage: is_large_dataset_function <function json>
is_large_dataset_function() {
    jq -e '[.inputs[]? | select(.schema == "signature-table")] | length > 0' <<<"$1" > /dev/null 2>&1
}

# Pick a size from the given list and print it. The texts are the approved ones.
# Usage: read_psi_size_choice <size>...
read_psi_size_choice() {
    local choices=("$@") i pick=""
    for i in "${!choices[@]}"; do
        echo "  $((i + 1))) Up to ${choices[$i]} records" >&2
    done
    while true; do
        prompt_for pick "Choose (1-${#choices[@]})"
        if [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#choices[@]} )); then
            printf '%s' "${choices[$((pick - 1))]}"
            return
        fi
        warn "Choose a number from 1 to ${#choices[@]}."
    done
}

# Creating a large-dataset permission: the data owner proposes the size (text A).
read_psi_size_class() {
    echo >&2
    echo "Dataset size" >&2
    info "Choose a size that fits the larger of the two datasets, yours or your partner's. A record is one row of your file. Your partner can confirm this size or increase it. Larger sizes cost more to run."
    read_psi_size_choice "${JL_PSI_SIZE_CLASSES[@]}"
}

# A size the partner has not confirmed yet. The partner confirms or increases it here (text B);
# the owner waits for that (text C). Nothing can be set up or encrypted before it is confirmed,
# because the platform withholds the table settings until then.
# Usage: psi_size_step <permission json> <permission id>
psi_size_step() {
    local perm="$1" perm_id="$2" state proposed role
    state="$(jq -r '.datasetSize.status // empty' <<<"$perm")"
    [[ "$state" == "proposed" ]] || return 0
    proposed="$(jq -r '.datasetSize.size' <<<"$perm")"
    role="$(jq -r '.yourRole // empty' <<<"$perm")"

    if [[ "$role" == "dataConsumer" ]]; then
        local i larger=() choice="" chosen=""
        for i in "${!JL_PSI_SIZE_CLASSES[@]}"; do
            [[ "${JL_PSI_SIZE_CLASSES[$i]}" == "$proposed" ]] && larger=("${JL_PSI_SIZE_CLASSES[@]:$((i + 1))}")
        done
        echo >&2
        echo "Confirm the dataset size" >&2
        info "Your partner proposed comparing datasets of up to $proposed records. If your dataset has $proposed records or fewer, confirm this size: a larger size costs more to run and hides nothing extra. Increase it only if your dataset is larger."
        echo "  1) Confirm up to $proposed  [default]" >&2
        (( ${#larger[@]} > 0 )) && echo "  2) Increase to" >&2
        prompt_for choice "Choose" "1"
        if [[ "$choice" == "2" ]] && (( ${#larger[@]} > 0 )); then
            chosen="$(read_psi_size_choice "${larger[@]}")"
            curl_jl POST "/api/fhe-permissions/$perm_id/dataset-size" -H "Content-Type: application/json" \
                --data-binary "$(jq -n --arg s "$chosen" '{action: "increase", datasetSize: $s}')" > /dev/null
            success "Dataset size: up to $chosen records."
        else
            curl_jl POST "/api/fhe-permissions/$perm_id/dataset-size" -H "Content-Type: application/json" \
                --data-binary '{"action":"confirm"}' > /dev/null
            success "Dataset size: up to $proposed records."
        fi
        return 0
    fi

    info "Waiting for your partner to confirm the dataset size (up to $proposed records). Encryption can start once it's confirmed."
    info "(Checking every 15 seconds. Ctrl+C stops; running this again picks up where it left off.)"
    while true; do
        sleep 15
        perm="$(fetch_permission "$perm_id")"
        [[ "$(jq -r '.datasetSize.status // empty' <<<"$perm")" == "confirmed" ]] && break
        wait_dot
    done
    wait_end
    if [[ "$(jq -r '.datasetSize.increased // false' <<<"$perm")" == "true" ]]; then
        info "Your partner increased the dataset size to up to $(jq -r '.datasetSize.size' <<<"$perm") records."
    fi
    success "Dataset size: up to $(jq -r '.datasetSize.size' <<<"$perm") records."
}

# Usage: create_permission <projectId> <fnSlug> <fnVersion> <consumerCollaborationId>
#                          [allowedExecutions] [resultVisibility]
# resultVisibility is "dataConsumer" (default) or "dataOwner". Mode "both"
# is deferred (needs transport-key infrastructure).
# Returns the new permission id on stdout.
create_permission() {
    local project_id="$1"
    local fn_slug="$2"
    local fn_version="$3"
    local consumer_id="$4"
    local allowed="${5:-100}"
    local result_visibility="${6:-dataConsumer}"
    local expiration="${7:-}"
    # A large-dataset function's dataset size ("64K"); empty for every other function.
    local size_class="${8:-}"

    local body
    body="$(jq -n \
        --arg pid       "$project_id" \
        --arg slug      "$fn_slug" \
        --arg ver       "$fn_version" \
        --arg consumer  "$consumer_id" \
        --argjson n     "$allowed" \
        --arg viewer    "$result_visibility" \
        --arg exp       "$expiration" \
        --arg size      "$size_class" \
        '{
            projectId:              $pid,
            fheFunction:            $slug,
            functionVersion:        $ver,
            dataConsumerCompanyId:  $consumer,
            allowedExecutions:      $n,
            resultVisibility:       $viewer,
            grantType:              "external"
        } + (if $exp != "" then {expirationDate: $exp} else {} end)
          + (if $size != "" then {datasetSize: $size} else {} end)')"

    local resp
    resp="$(curl_jl POST "/api/fhe-permissions" \
        -H "Content-Type: application/json" \
        --data-binary "$body")"

    if echo "$resp" | jq -e '.error' > /dev/null 2>&1; then
        err "POST /api/fhe-permissions failed:"
        echo "$resp" | jq . >&2
        return 1
    fi

    local pid
    pid="$(echo "$resp" | jq -r '.permission.id // .id // .permissionId // empty')"
    [[ -n "$pid" ]] \
        || { err "Permission creation succeeded but no id returned: $resp"; return 1; }
    echo "$pid"
}

# ============================================================
# NEW (rule-based-cross-match): rotation key augmentation (Path B)
# ============================================================
# Phase 4.5 helpers. Used by 04.5-rotation-keysetup.sh to drive the post-
# keysetup augmentation when the function definition's requiredEvalKeys
# includes "rotation" (the platform's rotation-key augmentation contract).
#
# Symmetric with the data-consumer helpers: same contract, same shape, same
# polling cadence. The protocol roles differ (Acme = owner / lead, Beta =
# consumer / main) but the platform-state plumbing is identical.

function_requires_rotation_keys() {
    local fn_def="${1:-$JL_WORKDIR/function-def.json}"
    [[ -f "$fn_def" ]] || return 1
    jq -e '(.requiredEvalKeys // ["relinearization", "sum"]) | index("rotation")' \
        "$fn_def" > /dev/null 2>&1
}

# True if the function-def declares a "sum" eval key (legacy default includes it).
# Rotation-free functions (e.g. decision-tree v2) omit it, so keysetup skips the
# sum contribution/combine/upload entirely (no oversized eval-sum key).
function_requires_sum_keys() {
    local fn_def="${1:-$JL_WORKDIR/function-def.json}"
    [[ -f "$fn_def" ]] || return 1
    jq -e '(.requiredEvalKeys // ["relinearization", "sum"]) | index("sum")' \
        "$fn_def" > /dev/null 2>&1
}

# True if the function-def declares a "relinearization" eval key. Additive-only
# functions (federated-average) declare requiredEvalKeys: [], and for those the whole
# relin exchange - rounds 1, 2 and the final combine - must be skipped. The platform
# knows this and goes straight to awaiting-finalization, so a script that waits for
# relin-round1-continue waits forever.
function_requires_relin_keys() {
    local fn_def="${1:-$JL_WORKDIR/function-def.json}"
    # No definition on disk yet: assume relin IS needed, which is the schema default and
    # what PowerShell already assumed. Guessing "not needed" makes the consumer skip
    # bundle 2 and deadlock against a peer that is waiting for it; guessing "needed" at
    # worst attempts an exchange the platform will reject.
    [[ -f "$fn_def" ]] || return 0
    jq -e '(.requiredEvalKeys // ["relinearization", "sum"]) | index("relinearization")'         "$fn_def" > /dev/null 2>&1
}

# WHICH HALF OF THE KEY CEREMONY THIS MACHINE RUNS: "lead" or "main".
#
# Lead and main build different key material and produce different partial decryptions, and
# the assignment is fixed once, when the joint key is built. It is NOT the same thing as the
# data role: a permission can be created in either direction inside one collaboration, so the
# data owner is not always the keysetup lead.
#
# Inferring it from the data role - which is what hardcoding it in 00-init amounted to - makes
# a reversed permission run the wrong half. The missing-file error that produces is the LUCKY
# outcome; with both filenames present it would partial-decrypt with the wrong role and return
# a silently wrong answer.
#
# Prints the platform's answer, or "" when the platform does not know (joint keys created
# before it was recorded are not backfilled). The caller then keeps its old behaviour.
get_platform_keysetup_role() {
    local state; state="$(get_keysetup_state 2>/dev/null || echo '{}')"
    echo "$state" | jq -r '.yourKeysetupRole // empty'
}

# The filename this machine's FHE secret share is stored under.
#
# Follows the KEYSETUP role, not the data role: on a reversed permission a
# party uses the other side's filename, which is what keeps the name describing the material.
# Nothing is renamed and no compatibility shim is needed.
secret_share_filename_for_role() {
    case "$1" in
        lead) echo "fhe_secret_key.bin" ;;
        main) echo "my_share_secret.bin" ;;
        *)    echo "" ;;
    esac
}

# Adopt the DATA role the platform reports for a permission, switching side profile if
# it is not the one we started with.
#
# The side we start as is a guess: it comes from which scenario bootstrap was run, or
# from the last collaboration's config.env. The permission's own `yourRole` is the
# answer, and a permission created in the other direction inside the same collaboration
# legitimately disagrees with the guess.
#
# Dying on that disagreement would make a reversed permission unreachable from the
# scripts entirely. Roles are read from the platform, not remembered as a choice.
adopt_data_role() {
    local your_role="$1"
    local want
    case "$your_role" in
        dataOwner)    want="data-owner" ;;
        dataConsumer) want="data-consumer" ;;
        "")           return 0 ;;  # platform did not say; keep what we have
        *) die "Permission reports an unknown role '$your_role'." ;;
    esac
    [[ "$want" == "$JULENNY_OUR_SIDE" ]] && return 0

    # No side yet (a brand-new collaboration) means there is nothing to contrast with.
    if [[ -n "$JULENNY_OUR_SIDE" ]]; then
        info "This permission makes this machine the ${want/-/ }, not the ${JULENNY_OUR_SIDE/-/ }."
        info "  Switching to the $want profile for the rest of this run."
    else
        info "This permission makes this machine the ${want/-/ }."
    fi
    JULENNY_OUR_SIDE="$want"
    export JULENNY_OUR_SIDE
    _jl_load_side_profile "$JULENNY_OUR_SIDE"
}

# The function-def input role this machine supplies inputs for, from its DATA role.
#
# This one really is the data role: the function definition labels its inputs dataOwner
# or queryAnalyst, and which of the two this machine answers to is decided per
# permission, not by the key ceremony.
my_function_input_role() {
    case "$JULENNY_OUR_SIDE" in
        data-owner)    echo "dataOwner" ;;
        data-consumer) echo "queryAnalyst" ;;
        *) die "Unknown JULENNY_OUR_SIDE='$JULENNY_OUR_SIDE'" ;;
    esac
}

# True when this machine runs the LEAD half of the key ceremony.
#
# JULENNY_ROLE comes from config.env, where 00-init wrote what the platform reported.
# Do not substitute the data role: they are the same answer only while the permission
# runs in the direction the collaboration was created in.
i_am_keysetup_lead() {
    [[ "${JULENNY_ROLE:-}" == "lead" ]]
}

# Evaluation keys this permission's function needs that the COLLABORATION cannot supply.
#
# Non-empty means keysetup is complete - the joint key really is built - and this permission
# still owes the rounds that build these keys. A collaboration is not limited by the scope of
# its first permission, so the answer is to run those rounds, not to start a new collaboration.
#
# Empty on a platform that predates the field, which is the safe reading: the run proceeds
# exactly as it did before.
get_missing_eval_keys() {
    local state; state="$(get_keysetup_state)"
    echo "$state" | jq -r '(.missingEvalKeys // []) | join(" ")'
}

get_pending_rotation_keysetup() {
    local state; state="$(get_keysetup_state)"
    echo "$state" | jq -c '.pendingRotationKeySetup // null'
}

# ---- verify the local public keys against the platform (twin in lib.ps1) ----
#
# Local key files are not trusted blindly. A rotation key built for an index set that
# has since changed looks exactly like a current one on disk, and without a comparison
# the divergence only shows up much later as a rotation round that never completes.
# This asks the platform what each public key SHOULD be and replaces anything that differs.
#
# PUBLIC KEYS ONLY. The secret share and the signing secret are never uploaded anywhere, so
# there is nothing to compare them with and nothing to re-fetch. Losing one of those is a
# different problem, and docs/keys-and-backup.md is where it is answered.
#
# Never fatal. A stale key that is fixed here saves a failed run; a manifest that cannot be
# read must not stop a run that would otherwise work.
verify_local_keys() {
    # Deliberately NOT curl_jl: that helper dies on a 404, and a platform that predates
    # this endpoint answers exactly that. A missing manifest must skip the check, never
    # end the run.
    local manifest
    manifest="$(curl -sS -H "x-api-key: $JULENNY_API_KEY" \
        "$JULENNY_API_BASE/api/fhe-permissions/$JULENNY_PERMISSION_ID/key-manifest" 2>/dev/null || echo '')"
    if [[ -z "$manifest" ]] || ! echo "$manifest" | jq -e '.keys' > /dev/null 2>&1; then
        info "Key manifest unavailable; skipping the local key check."
        return 0
    fi

    # Key type -> the name the scripts store it under. Not derived: 'joint_relin_key' is
    # written as final_relin_key.bin, and a guess would report a good key as missing and
    # then overwrite it.
    local -A key_files=(
        [joint_public_key]="joint_public_key.bin"
        [joint_relin_key]="final_relin_key.bin"
        [eval_sum_key]="final_sum_key.bin"
        [rotation]="rotation-combined.bin"
    )

    local checked=0 repaired=0
    local key_type
    for key_type in $(echo "$manifest" | jq -r '.keys | keys[]'); do
        local file="${key_files[$key_type]:-$key_type.bin}"
        local path="$JL_KEYS_DIR/$file"
        local want; want="$(echo "$manifest" | jq -r --arg k "$key_type" '.keys[$k].sha256Hex // empty')"
        local url;  url="$(echo "$manifest"  | jq -r --arg k "$key_type" '.keys[$k].downloadUrl // empty')"

        if [[ -z "$want" ]]; then
            # Registered by a toolkit that predates the digest. Say so rather than implying
            # a check happened.
            info "  $key_type: no checksum on the platform, cannot be checked."
            continue
        fi

        checked=$((checked + 1))
        local have=""
        [[ -f "$path" ]] && have="$(sha256sum "$path" | cut -d' ' -f1)"
        if [[ "$have" == "$want" ]]; then
            continue
        fi

        if [[ -z "$url" ]]; then
            warn "  $key_type: local copy differs from the platform and no download URL was offered."
            continue
        fi
        if [[ -z "$have" ]]; then
            info "  $key_type: not on this machine, fetching..."
        else
            warn "  $key_type: the local copy is NOT the key this collaboration agreed on. Replacing it."
        fi
        mkdir -p "$JL_KEYS_DIR"
        if ! curl -sSf -o "$path.tmp" "$url"; then
            warn "  $key_type: download failed; leaving the existing file alone."
            rm -f "$path.tmp"
            continue
        fi
        local got; got="$(sha256sum "$path.tmp" | cut -d' ' -f1)"
        if [[ "$got" != "$want" ]]; then
            # A truncated download replacing a good key is worse than no repair at all.
            warn "  $key_type: the downloaded file does not match its checksum; keeping the old one."
            rm -f "$path.tmp"
            continue
        fi
        mv "$path.tmp" "$path"
        repaired=$((repaired + 1))
        success "  $key_type: refreshed from the platform."
    done

    if (( checked == 0 )); then
        info "No checksums available yet; nothing to check."
    elif (( repaired == 0 )); then
        success "All $checked public key(s) on this machine match the platform."
    else
        success "$repaired of $checked public key(s) refreshed."
    fi
}

get_pending_rotation_indices_csv() {
    local prks; prks="$(get_pending_rotation_keysetup)"
    [[ "$prks" == "null" || -z "$prks" ]] && { echo ""; return 0; }
    echo "$prks" | jq -r '.indices // [] | join(",")'
}

get_rotation_status() {
    local prks; prks="$(get_pending_rotation_keysetup)"
    [[ "$prks" == "null" || -z "$prks" ]] && { echo "absent"; return 0; }
    echo "$prks" | jq -r '.status // "absent"'
}

wait_for_pending_rotation_indices() {
    local description="${1:-platform to derive rotation indices}"
    wait_start "Waiting for $description..."
    while true; do
        local prks; prks="$(get_pending_rotation_keysetup 2>/dev/null || echo "null")"
        if [[ "$prks" != "null" && -n "$prks" ]]; then
            local n; n="$(echo "$prks" | jq -r '.indices // [] | length')"
            if [[ "$n" =~ ^[0-9]+$ ]] && (( n > 0 )); then
                wait_end
                success "Platform derived $n rotation indices."
                return 0
            fi
            local status; status="$(echo "$prks" | jq -r '.status // ""')"
            if [[ "$status" == "complete" ]]; then
                wait_end
                info "Platform derived an empty index set and transitioned to complete."
                info "No rotation keys needed for this execution."
                return 0
            fi
        fi
        wait_dot
        sleep 15
    done
}

wait_for_rotation_status() {
    local target_status="$1"
    local last_status=""
    wait_start "Waiting for rotation keysetup status: $target_status"
    while true; do
        local current; current="$(get_rotation_status 2>/dev/null || echo "absent")"
        if [[ "$current" == "$target_status" ]]; then
            wait_end
            success "Rotation keysetup status is now '$target_status'."
            return 0
        fi
        # The current status is said once, and again only when it changes.
        if [[ "$current" != "$last_status" ]]; then
            wait_end
            info "Rotation keysetup status: $current"
            last_status="$current"
        fi
        wait_dot
        sleep 15
    done
}

get_rotation_round_offset() {
    local kind="$1"
    local state; state="$(get_keysetup_state)"
    local total; total="$(echo "$state" | jq -r '.totalRounds // 0')"
    local prks; prks="$(echo "$state" | jq -c '.pendingRotationKeySetup // null')"
    local base
    if [[ "$prks" == "null" || -z "$prks" ]]; then
        base="$total"
    else
        base=$(( total - 3 ))
    fi
    case "$kind" in
        round1)          echo $(( base + 1 )) ;;
        round1-continue) echo $(( base + 2 )) ;;
        combine)         echo $(( base + 3 )) ;;
        *) die "get_rotation_round_offset: unknown kind '$kind'" ;;
    esac
}

# ============================================================
# NEW (rule-based-cross-match): plaintext dataset upload
# ============================================================

# Upload a PLAINTEXT file to /api/fhe-data-upload (no julenny-toolkit encrypt
# pass). For functions like rule-based-cross-match whose function-def declares
# some inputs as plaintext (dictionaries, rule lists, etc.), each such
# input gets its own dataset bundle.
#
# The endpoint itself is the same multipart endpoint used for encrypted
# uploads; the platform treats the bytes opaquely. The script flags the
# upload as plaintext via a metadata field ("kind") so the platform / VS
# can audit later that this dataset was intentionally not encrypted.
#
# Usage: upload_plaintext_dataset <file-path> <dataset-name>
# Returns the new dataset id on stdout.
upload_plaintext_dataset() {
    local file_path="$1"
    local dataset_name="$2"
    local kind="${3:-plaintext}"   # "plaintext" (raw input) or "ciphertext" (encrypted bundle)
    # Which function input this file is for. Recorded on the dataset so later pickers can
    # offer it for THIS input and not for every other one.
    local input_name="${4:-}"

    [[ -f "$file_path" ]] || die "upload_plaintext_dataset: file not found: $file_path"

    local size_bytes; size_bytes="$(stat -c%s "$file_path")"
    local id
    if (( size_bytes < JL_INLINE_THRESHOLD_BYTES )); then
        info "Uploading ${kind^^} $file_path as '$dataset_name' (single-shot, ${size_bytes} bytes)..."
        local resp
        resp="$(curl -sS -X POST \
            -H "x-api-key: $JULENNY_API_KEY" \
            -F "file=@$file_path" \
            -F "name=$dataset_name" \
            -F "kind=$kind" \
            -F "inputName=$input_name" \
            "$JULENNY_API_BASE/api/fhe-data-upload?permissionId=$JULENNY_PERMISSION_ID")"
        if echo "$resp" | jq -e '.error' > /dev/null 2>&1; then
            err "Plaintext upload failed:"
            echo "$resp" | jq . >&2
            return 1
        fi
        id="$(echo "$resp" | jq -r '.datasetId // empty')"
        [[ -n "$id" ]] \
            || { err "Plaintext upload succeeded but no datasetId returned: $resp"; return 1; }
    else
        # Large bundle: signed-URL flow (upload-url -> PUT to object storage -> confirm),
        # so the bytes bypass the ~32MB API body cap (the 413 path).
        info "Uploading ${kind^^} $file_path as '$dataset_name' via signed URL (${size_bytes} bytes, exceeds inline cap)..."
        local url_resp up_url
        url_resp="$(curl_jl POST "/api/fhe-data-upload/upload-url" \
            -H "Content-Type: application/json" \
            --data-binary "$(jq -n --arg n "$dataset_name" --arg p "$JULENNY_PERMISSION_ID" \
                '{name: $n, permissionId: $p}')")"
        up_url="$(echo "$url_resp" | jq -r '.uploadUrl // empty')"
        id="$(echo "$url_resp" | jq -r '.datasetId // empty')"
        [[ -n "$up_url" && -n "$id" ]] || { err "upload-url failed: $url_resp"; return 1; }
        # The returned range is what the URL was signed over - for a single-file upload it is the
        # headroom left in the plan, not this file's size - so it goes back verbatim.
        local up_range; up_range="$(echo "$url_resp" | jq -r '.contentLengthRange // empty')"
        local put_code
        put_code="$(curl -sS -o /dev/null -w '%{http_code}' \
            -X PUT "$up_url" \
            -H "Content-Type: application/octet-stream" \
            ${up_range:+-H "x-goog-content-length-range: $up_range"} \
            --upload-file "$file_path")"
        [[ "$put_code" == "200" || "$put_code" == "204" ]] \
            || { err "object storage PUT returned HTTP $put_code (403 here means the file is bigger than the ${up_range:-unbounded} bytes the URL was signed for - the plan's remaining storage)"; return 1; }
        local confirm_resp
        confirm_resp="$(curl_jl POST "/api/fhe-data-upload/confirm" \
            -H "Content-Type: application/json" \
            --data-binary "$(jq -n --arg id "$id" --arg n "$dataset_name" \
                --arg f "$(basename "$file_path")" --arg p "$JULENNY_PERMISSION_ID" --arg k "$kind" \
                --arg in "$input_name" \
                '{datasetId: $id, name: $n, kind: $k, fileName: $f, permissionId: $p, inputName: $in, retentionDays: 90}')")"
        if echo "$confirm_resp" | jq -e '.error' > /dev/null 2>&1; then
            err "Plaintext upload confirm failed:"
            echo "$confirm_resp" | jq . >&2
            return 1
        fi
        id="$(echo "$confirm_resp" | jq -r '.datasetId // empty')"
        [[ -n "$id" ]] \
            || { err "Confirm succeeded but no datasetId returned: $confirm_resp"; return 1; }
    fi
    echo "$id"
}

# Returns 0 if EVERY input declared in the function-def has a datasetId on
# the platform via /preferred-datasets, 1 otherwise. Used as a gate before
# triggering execution: if the peer has not yet finished their 04-encrypt,
# the platform side rejects with a "inputs without a declared pick yet"
# error. Better to gate on the script side so watch mode polls cleanly.
all_required_inputs_declared() {
    local fn_def="${1:-$JL_WORKDIR/function-def.json}"
    [[ -f "$fn_def" ]] || return 1
    local resp; resp="$(curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID/preferred-datasets" 2>/dev/null || echo "{}")"
    local input
    for input in $(jq -r ".inputs[]?.name // empty" "$fn_def"); do
        if [[ -z "$(echo "$resp" | jq -r --arg n "$input" ".[\$n].datasetId // empty")" ]]; then
            return 1
        fi
    done
    return 0
}

# ============================================================
# Result-visibility flows (0.5.5): releaser_flow + viewer_flow
# ============================================================
# These two helpers do the threshold-decrypt work. Which one your side
# runs depends on resultVisibility (see am_i_viewer / am_i_releaser):
#
#   releaser_flow:  polls for an awaiting-release execution, downloads the
#                   encrypted result, produces this side's partial
#                   decryption (using our keysetup role, lead or main),
#                   signs it, and uploads it via /partial-decrypt. This
#                   side never sees the plaintext.
#
#   viewer_flow:    polls for a released execution, picks one if multiple,
#                   downloads the encrypted result + the peer's partial,
#                   produces this side's local partial, combines both
#                   partials, and renders the plaintext answer per the
#                   function-def's output.layout.
#
# Same code on both sides (Acme + Beta); the only side-specific piece is
# the path to the local FHE secret share, passed in as $1 (acme uses
# fhe_secret_key.bin, beta uses my_share_secret.bin -- legacy asymmetric
# naming).

# Run the releaser-side flow: poll awaiting-release, partial-decrypt, sign,
# upload. Takes one arg: the local FHE secret-share file path.
releaser_flow() {
    local my_secret="$1"
    [[ -f "$my_secret" ]] || die "Missing FHE secret share at $my_secret. Did keysetup complete on this machine?"

    step "Releaser flow: partial-decrypt and upload (resultVisibility: $(get_result_visibility))"

    # 1. Poll for awaiting-release executions. There can be MORE THAN ONE:
    # e.g. an older execution whose result is unusable (produced by a broken
    # engine build) cannot be released and still occupies the queue until the
    # platform can cancel it. Attempt EVERY one and skip failures, so a
    # poison execution does not block releasing the current cycle's run.
    wait_start "Polling for awaiting-release executions on permission $JULENNY_PERMISSION_ID..."
    local -A skip_ids=()
    local released=0 failed=0
    local exec_ids=() pending=() exec_id
    # What the queue looks like is said once, and again only when it changes. The line
    # above already says there is nothing yet.
    local none_note="No awaiting-release execution yet." note last_note
    last_note="$none_note"

    while true; do
        local list_resp
        list_resp="$(curl_jl GET \
            "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=awaiting-release")"
        mapfile -t exec_ids < <(echo "$list_resp" | jq -r '.executions[]?.id // empty')

        # Filter out executions we already tried and could not release; they
        # stay awaiting-release until the platform cancels them, and must not
        # block waiting for the current cycle's execution.
        pending=()
        for exec_id in "${exec_ids[@]}"; do
            [[ -n "${skip_ids[$exec_id]:-}" ]] || pending+=("$exec_id")
        done

        if (( ${#pending[@]} > 0 )); then
            wait_end
            info "Attempting ${#pending[@]} awaiting-release execution(s)..."
        for exec_id in "${pending[@]}"; do
            echo
            info "Releasing execution $exec_id..."
            local result_bin="$JL_KEYS_DIR/result-$exec_id.bin"
            local partial_bin="$JL_KEYS_DIR/releaser-partial-$exec_id.bin"
            local sig_bin="$JL_KEYS_DIR/releaser-partial-$exec_id.sig"

            # 2. Download encrypted result.
            local http_code; http_code="$(curl -sS -w '%{http_code}' -o "$result_bin" \
                -H "x-api-key: $JULENNY_API_KEY" \
                "$JULENNY_API_BASE/api/executions/$exec_id/result")"
            if [[ "$http_code" != "200" || ! -s "$result_bin" ]]; then
                warn "Could not download the result for $exec_id (HTTP $http_code). Skipping it."
                rm -f "$result_bin"
                skip_ids[$exec_id]=1
                failed=$(( failed + 1 ))
                continue
            fi
            success "Encrypted result: $result_bin ($(stat -c%s "$result_bin") bytes)"

            # 3. Partial-decrypt locally with the keysetup role (lead vs main).
            # JULENNY_ROLE is "lead" for Acme, "main" for Beta - this is
            # independent of resultVisibility (it was fixed at keysetup time).
            # Failure here is per-execution, not fatal: a result produced under a
            # foreign crypto context (broken engine build) aborts the CLI; that
            # execution is skipped and stays awaiting-release for the platform
            # to cancel.
            info "Producing partial decryption (keysetup role: $JULENNY_ROLE)..."
            local lead_flag=""
            [[ "$JULENNY_ROLE" == "lead" ]] && lead_flag="--lead"
            if ! julenny-toolkit crypto partial-decrypt \
                --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
                --input "$result_bin" \
                --secret-key "$my_secret" \
                --output "$partial_bin" \
                $lead_flag \
                > /dev/null; then
                warn "partial-decrypt FAILED for execution $exec_id (see error above)."
                warn "  Skipping it. It stays awaiting-release; ask the platform side to"
                warn "  cancel/fail it if its result is known to be unusable."
                skip_ids[$exec_id]=1
                failed=$(( failed + 1 ))
                continue
            fi
            success "Partial decrypt: $partial_bin ($(stat -c%s "$partial_bin") bytes)"

            # 4. Sign the partial bytes.
            info "Signing the partial decrypt with the registered signing key..."
            julenny-toolkit crypto sign \
                --input "$partial_bin" \
                --secret-key "$JULENNY_SIGNING_SECRET" \
                --output "$sig_bin" \
                > /dev/null
            local sig_hex; sig_hex="$(xxd -p -c 256 "$sig_bin" | tr -d '\n')"
            [[ ${#sig_hex} -eq 128 ]] || die "Signature is ${#sig_hex} hex chars, expected 128."

            # 5. Upload via multipart formdata.
            info "Uploading partial decrypt to platform..."
            local resp; resp="$(curl -sS -X POST \
                -H "x-api-key: $JULENNY_API_KEY" \
                -H "x-jl-signature: $sig_hex" \
                -F "file=@$partial_bin" \
                "$JULENNY_API_BASE/api/executions/$exec_id/partial-decrypt")"
            local state; state="$(echo "$resp" | jq -r '.state // empty')"
            if [[ "$state" == "released" ]]; then
                success "Released. Execution state: $state."
                released=$(( released + 1 ))
            else
                warn "Upload may have failed for $exec_id. Response: $resp"
                skip_ids[$exec_id]=1
                failed=$(( failed + 1 ))
            fi
        done
            (( released > 0 )) && break
            # Every pending execution failed and is now in skip_ids. Keep
            # polling for a NEW execution instead of giving up.
        fi
        if (( ${#exec_ids[@]} > 0 )); then
            note="Only unreleasable execution(s) in the queue [${exec_ids[*]}]; waiting for a new one."
        else
            note="$none_note"
        fi
        if [[ "$note" != "$last_note" ]]; then
            wait_end
            info "$note"
            last_note="$note"
        fi
        wait_dot
        sleep 15
    done

    echo
    success "Released $released execution(s)."
    if (( failed > 0 )); then
        warn "$failed execution(s) could NOT be released and remain awaiting-release"
        warn "  until the platform cancels them."
    fi

    echo
    info "Next step:"
    echo "  The viewer side can now run their decrypt script to combine partials and"
    echo "  reveal the plaintext answer."
}

# Run the viewer-side flow: poll released, pick exec, download result +
# peer partial, partial-decrypt locally, combine, render answer. Takes one
# arg: the local FHE secret-share file path.
viewer_flow() {
    local my_secret="$1"
    [[ -f "$my_secret" ]] || die "Missing FHE secret share at $my_secret. Did keysetup complete on this machine?"

    step "Viewer flow: combine partials and reveal the plaintext (resultVisibility: $(get_result_visibility))"

    # 1. Find the execution to decrypt.
    #
    # If THIS machine just triggered an execution, 05-run-query persisted its
    # id in the per-permission cycle marker (jl_exec_marker). Wait for that specific
    # execution to be released, rather than offering older released ones
    # (decrypting a stale execution was an easy operator mistake). Without a
    # marker, fall back to the released-executions picker, which supports
    # 'r' to refresh the list while the releaser side catches up.
    local want_exec=""
    local marker; marker="$(jl_exec_marker)"
    [[ -f "$marker" ]] && want_exec="$(cat "$marker")"

    # Belt and braces: a marker can still go stale within one permission when a cycle
    # aborts. The execution document names its own permission, so check rather than trust.
    if [[ -n "$want_exec" ]]; then
        local mark_doc mark_perm
        mark_doc="$(curl_jl GET "/api/executions/$want_exec" 2>/dev/null || echo '{}')"
        mark_perm="$(echo "$mark_doc" | jq -r '.permissionId // empty')"
        if [[ -n "$mark_perm" && "$mark_perm" != "$JULENNY_PERMISSION_ID" ]]; then
            warn "Ignoring a cycle marker for execution $want_exec; it belongs to permission $mark_perm, not this one."
            rm -f "$marker"
            want_exec=""
        fi
    fi

    local list_resp count exec_id="" exec_when=""
    # The execution's state, or the empty queue, is said once and again only when it
    # changes. Without a marker, the line below already says the queue is empty.
    local none_note="No released execution yet." note="" last_note=""

    if [[ -n "$want_exec" ]]; then
        wait_start "Waiting for this cycle's execution ($want_exec) to be released..."
    else
        wait_start "Polling for released executions on permission $JULENNY_PERMISSION_ID..."
        last_note="$none_note"
    fi

    while true; do
        if [[ -n "$want_exec" ]]; then
            local want_doc want_state
            want_doc="$(curl_jl GET "/api/executions/$want_exec")"
            want_state="$(echo "$want_doc" | jq -r '.state // "unknown"')"
            case "$want_state" in
                released)
                    exec_id="$want_exec"
                    exec_when="$(echo "$want_doc" | jq -r '.releasedAt // .triggeredAt // "unknown date"')"
                    rm -f "$marker"
                    wait_end
                    success "This cycle's execution is released: $exec_id ($exec_when)"
                    break
                    ;;
                failed)
                    wait_end
                    warn "Execution $want_exec failed; falling back to the released-executions picker."
                    echo "$want_doc" | jq . >&2
                    rm -f "$marker"
                    want_exec=""
                    continue
                    ;;
                *)
                    note="Execution $want_exec is '$want_state', waiting for release."
                    ;;
            esac
        else
            list_resp="$(curl_jl GET \
                "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=released")"
            count="$(echo "$list_resp" | jq '.executions | length')"
            if (( count > 0 )); then
                wait_end
                break
            fi
            note="$none_note"
        fi
        if [[ "$note" != "$last_note" ]]; then
            wait_end
            info "$note"
            last_note="$note"
        fi
        wait_dot
        sleep 15
    done

    if [[ -z "$exec_id" ]]; then
        # Which of these has this machine already revealed? A run that asked for a NEW
        # cycle must not be offered the previous one: in a test transcript a replayed
        # answer is indistinguishable from a fresh pass. When exactly one is still
        # unrevealed here, that is unambiguously the one wanted; take it.
        local undecrypted_ids=() e_id
        for e_id in $(echo "$list_resp" | jq -r '.executions[]?.id'); do
            [[ -f "$JL_KEYS_DIR/my-partial-$e_id.bin" ]] || undecrypted_ids+=("$e_id")
        done

        if (( count > 1 && ${#undecrypted_ids[@]} == 1 )); then
            exec_id="${undecrypted_ids[0]}"
            exec_when="$(echo "$list_resp" | jq -r --arg i "$exec_id" \
                '.executions[] | select(.id == $i) | .releasedAt // .triggeredAt // "unknown date"')"
            success "Only one released execution has not been revealed here: $exec_id ($exec_when)"
            info "  ($(( count - 1 )) other released execution(s) were already decrypted on this machine.)"
        elif (( count == 1 )); then
            exec_id="$(echo "$list_resp"   | jq -r '.executions[0].id')"
            exec_when="$(echo "$list_resp" | jq -r '.executions[0].releasedAt // .executions[0].triggeredAt // "unknown date"')"
            success "Single released execution: $exec_id ($exec_when)"
        else
            while true; do
                info "Found $count released executions (newest first):"
                # Mark the ones already revealed here, so a stale pick is a deliberate one.
                local seen_json="[]" s_id
                for s_id in $(echo "$list_resp" | jq -r '.executions[]?.id'); do
                    if [[ -f "$JL_KEYS_DIR/my-partial-$s_id.bin" ]]; then
                        seen_json="$(echo "$seen_json" | jq --arg i "$s_id" '. + [$i]')"
                    fi
                done
                echo "$list_resp" | jq -r --argjson seen "$seen_json" '.executions | to_entries[] | "  \(.key + 1)) \(.value.id)  (\(.value.releasedAt // .value.triggeredAt // "unknown date"))\(if ($seen | index(.value.id)) then "  [already revealed here]" else "" end)"'
                local choice
                prompt_for choice "Pick an execution (1-$count, or r to refresh)" "1"
                if [[ "${choice,,}" == "r" ]]; then
                    info "Refreshing the released-executions list..."
                    list_resp="$(curl_jl GET \
                        "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=released")"
                    count="$(echo "$list_resp" | jq '.executions | length')"
                    continue
                fi
                if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= count )); then
                    exec_id="$(echo "$list_resp"   | jq -r ".executions[$((choice - 1))].id")"
                    exec_when="$(echo "$list_resp" | jq -r ".executions[$((choice - 1))].releasedAt // .executions[$((choice - 1))].triggeredAt // \"unknown date\"")"
                    success "Selected: $exec_id ($exec_when)"
                    break
                fi
                warn "Invalid choice: $choice (must be between 1 and $count, or r). Try again."
            done
        fi
    fi

    local result_bin="$JL_KEYS_DIR/result-$exec_id.bin"
    local peer_partial_bin="$JL_KEYS_DIR/peer-partial-$exec_id.bin"
    local my_partial_bin="$JL_KEYS_DIR/my-partial-$exec_id.bin"

    # 2. Download encrypted result.
    info "Downloading encrypted result from platform..."
    local http_code; http_code="$(curl -sS -w '%{http_code}' -o "$result_bin" \
        -H "x-api-key: $JULENNY_API_KEY" \
        "$JULENNY_API_BASE/api/executions/$exec_id/result")"
    if [[ "$http_code" == "403" ]]; then
        rm -f "$result_bin"
        die "Platform says the result isn't released yet. Has the releaser side run their script?"
    elif [[ "$http_code" != "200" ]]; then
        err "Platform returned HTTP $http_code when downloading the result."
        cat "$result_bin" >&2 || true
        rm -f "$result_bin"
        die "Cannot proceed."
    fi
    [[ -s "$result_bin" ]] || die "Result file is empty."
    success "Encrypted result: $result_bin ($(stat -c%s "$result_bin") bytes)"

    # 3. Download the releaser side's partial.
    info "Downloading peer's partial decrypt..."
    http_code="$(curl -sS -w '%{http_code}' -o "$peer_partial_bin" \
        -H "x-api-key: $JULENNY_API_KEY" \
        "$JULENNY_API_BASE/api/executions/$exec_id/partial")"
    if [[ "$http_code" != "200" ]]; then
        err "Platform returned HTTP $http_code when downloading the peer's partial."
        cat "$peer_partial_bin" >&2 || true
        rm -f "$peer_partial_bin"
        die "Releaser may not have uploaded yet."
    fi
    [[ -s "$peer_partial_bin" ]] || die "Peer's partial is empty."
    success "Peer's partial: $peer_partial_bin ($(stat -c%s "$peer_partial_bin") bytes)"

    # 4. Produce this side's local partial. Use the keysetup role flag.
    info "Producing this side's local partial decryption (keysetup role: $JULENNY_ROLE)..."
    local lead_flag=""
    [[ "$JULENNY_ROLE" == "lead" ]] && lead_flag="--lead"
    julenny-toolkit crypto partial-decrypt \
        --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
        --input "$result_bin" \
        --secret-key "$my_secret" \
        --output "$my_partial_bin" \
        $lead_flag \
        > /dev/null
    success "Our partial: $my_partial_bin"

    # 5. Combine both partials and render the answer.
    # Branching driven by the function-def's output.layout. See
    # original 06-decrypt.sh, now 06-end-of-cycle.sh, for the full rationale.
    local function_def="$JL_WORKDIR/function-def.json"
    local output_layout="scalar"
    if [[ -f "$function_def" ]]; then
        output_layout="$(jq -r '.output.layout // "scalar"' "$function_def")"
    fi

    # Weight-vector functions (e.g. federated-average) produce REAL-valued
    # slots (fractional model weights). Integer rounding would destroy them,
    # so combine with --real and skip the indicator-style analysis entirely.
    local weight_inputs=0
    if [[ -f "$function_def" ]]; then
        weight_inputs="$(jq '[.inputs[]? | select(.schema == "weight-vector")] | length' "$function_def")"
    fi

    step "Decrypting the answer (combining both partials)..."

    if (( weight_inputs > 0 )); then
        # How many slots to show: the operator's own input vector length is
        # the best guess (JULENNY_INPUT_CSV is persisted by 04-encrypt);
        # JULENNY_SHOW_SLOTS overrides; fallback 16.
        local n_slots="${JULENNY_SHOW_SLOTS:-}"
        if [[ -z "$n_slots" && -n "${JULENNY_INPUT_CSV:-}" && -f "${JULENNY_INPUT_CSV:-}" ]]; then
            # grep -c '' not wc -l: wc counts newlines, so it undercounts by
            # one when the operator's file has no trailing newline.
            n_slots="$(grep -c '' < "$JULENNY_INPUT_CSV")"
        fi
        [[ -n "$n_slots" && "$n_slots" -gt 0 ]] || n_slots=16
        julenny-toolkit crypto combine \
            --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
            --partials "$peer_partial_bin" "$my_partial_bin" \
            --real --show-slots "$n_slots"
        echo
        success "Decryption complete. The combined (averaged) vector is shown above."
        echo
        info "Showing the first $n_slots slots. To see more: re-run 'julenny-toolkit crypto combine'"
        info "with a larger --show-slots, or set JULENNY_SHOW_SLOTS and re-run this script."
        return 0
    fi

    # Large-dataset count: G partial sums repeated across the slots, not an itemized vector,
    # although its output layout is packed-int-vector. Only the total is shown.
    if [[ -f "$function_def" && "$(jq -r '.slug // empty' "$function_def")" == "joint-record-overlap-large-count" ]]; then
        psi_combine_count "$peer_partial_bin" "$my_partial_bin"
        return 0
    fi
    # Large-dataset itemized: the matching rows of this party's own CSV.
    if [[ -f "$function_def" && "$(jq -r '.slug // empty' "$function_def")" == "joint-record-overlap-large-itemized" ]]; then
        psi_resolve_itemized "$peer_partial_bin" "$my_partial_bin" "$function_def" "$exec_id"
        return 0
    fi

    local combine_json; combine_json="$(julenny-toolkit crypto combine \
        --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
        --partials "$peer_partial_bin" "$my_partial_bin" \
        --non-zero --json)"

    local non_zero total_slots
    non_zero="$(   echo "$combine_json" | jq -r '.nonZeroSlots')"
    total_slots="$(echo "$combine_json" | jq -r '.totalSlots')"
    info "Combined plaintext: $non_zero non-zero slot(s) out of $total_slots."
    info "Function output layout: $output_layout"

    case "$output_layout" in
        scalar|scalar-int)
            local answer; answer="$(echo "$combine_json" | jq -r '.answer // empty')"
            echo
            if [[ -n "$answer" ]]; then
                success "Answer: $answer"
            else
                warn "Output is declared '$output_layout' but combine didn't report a uniform answer."
                warn "Raw non-zero slot positions and values:"
                echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | to_entries[] | "    [\(.key)] = \(.value)"'
            fi
            ;;
        packed-real-vector)
            # Real-valued score vector (e.g. decision-tree per-class scores).
            # Show the actual slot values; the predicted class is the argmax. This
            # is NOT an indicator vector, so do not resolve slots against a dataset.
            local n_show="${JULENNY_SHOW_SLOTS:-8}"
            echo
            julenny-toolkit crypto combine \
                --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
                --partials "$peer_partial_bin" "$my_partial_bin" \
                --real --show-slots "$n_show"
            echo
            success "Decryption complete. The real-valued result vector is shown above (predicted class = argmax)."
            ;;
        packed-int-vector|indicator-hash)
            # Itemized indicator vector: resolve hash-bucket positions back to
            # record names against THIS side's own
            # dataset CSV. Works for either viewer: each side resolves against
            # the encrypted indicator input matching its own role (dataOwner
            # for the owner, queryAnalyst for the consumer).
            local my_role input_name
            if [[ "$JULENNY_OUR_SIDE" == "data-owner" ]]; then my_role="dataOwner"; else my_role="queryAnalyst"; fi
            input_name="$(jq -r --arg r "$my_role" '[.inputs[]? | select(.role == $r) | select((.encoding // "") | startswith("plaintext") | not)][0].name // empty' "$function_def" 2>/dev/null)"
            [[ -n "$input_name" ]] || input_name="${JULENNY_INPUT_NAME:-}"
            # Rule-pair functions (rule-based-cross-match family): the output
            # slot index is the ROW NUMBER in the pair-list input (0-based,
            # blank lines skipped) - "a nonzero value at position i means
            # rule pair i was matched". Hash-based resolve-indicator does NOT
            # apply; print the matched rows of the pair list directly.
            local pair_input
            pair_input="$(jq -r '[.inputs[]? | select((.layout // "") == "pair-list")][0].name // empty' "$function_def" 2>/dev/null)"
            if [[ -n "$pair_input" ]]; then
                echo
                if (( non_zero == 0 )); then
                    success "Answer: 0 matches. (No rule pair was satisfied by both sides.)"
                else
                    # Best source for the pair list: the local path recorded
                    # when this side uploaded it (my_plaintext_paths.json).
                    local pair_file=""
                    if [[ -f "$JL_WORKDIR/my_plaintext_paths.json" ]]; then
                        pair_file="$(jq -r --arg n "$pair_input" '.[$n].path // empty' "$JL_WORKDIR/my_plaintext_paths.json")"
                    fi
                    if [[ -z "$pair_file" || ! -f "$pair_file" ]]; then
                        pair_file="$(pick_data_file "File with the '$pair_input' rows used for this run")"
                    fi
                    info "Pair list: $pair_file"
                    local _rows=() _row _slot
                    while IFS= read -r _row; do _rows+=("$_row"); done \
                        < <(grep -v '^[[:space:]]*$' "$pair_file")
                    success "Matched rule pairs (satisfied by BOTH sides):"
                    for _slot in $(echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | keys_unsorted[]' | sort -n); do
                        if (( _slot < ${#_rows[@]} )); then
                            echo "    pair $_slot: ${_rows[$_slot]}"
                        else
                            warn "    pair $_slot: index beyond the pair list ($((${#_rows[@]})) rows) - wrong file?"
                        fi
                    done
                fi
            # binary-indicator functions (negotiation-matrix family): slots
            # are GRID POSITIONS in the agreed term grid, not hash buckets,
            # so resolve-indicator does not apply. Print positions directly.
            elif [[ -f "$function_def" && -n "$input_name" ]] && \
               jq -e --arg n "$input_name" \
                  '.inputs[]? | select(.name == $n and .schema == "binary-indicator")' \
                  "$function_def" >/dev/null 2>&1; then
                echo
                if (( non_zero == 0 )); then
                    success "Answer: 0 matches. (No grid position was accepted by both sides.)"
                else
                    success "Both sides accepted these grid positions:"
                    echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | to_entries[] | "    position \(.key)  (slot value \(.value))"'
                    info "Map positions back to contract terms with your grid file (comment lines excluded)."
                fi
            elif true; then
                if (( non_zero == 0 )); then
                    echo
                    success "Answer: 0 matches.  (No slots overlapped; the two datasets are disjoint.)"
                elif [[ ! -f "$function_def" ]]; then
                    warn "No function-def at $function_def; cannot resolve indicator slots."
                    echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | to_entries[] | "    [\(.key)] = \(.value)"'
                elif [[ -z "$input_name" ]]; then
                    warn "Could not determine this side's indicator input from the function-def."
                    warn "Set JULENNY_INPUT_NAME to your indicator input and re-run to resolve names."
                    echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | to_entries[] | "    [\(.key)] = \(.value)"'
                else
                    local exec_doc input_idx my_datasets_json my_dset_id="" my_dset_name=""
                    exec_doc="$(curl_jl GET "/api/executions/$exec_id")"
                    # /execute maps inputDatasetIds positionally to the
                    # function-def's .inputs[] order, so the dataset behind
                    # OUR indicator input sits at that input's index.
                    # (Scanning for "any dataset of ours" picked the wrong
                    # one when this side owned several inputs.)
                    input_idx="$(jq -r --arg n "$input_name" '(.inputs | map(.name) | index($n)) // empty' "$function_def")"
                    [[ -n "$input_idx" ]] && my_dset_id="$(echo "$exec_doc" | jq -r ".inputDatasetIds[$input_idx] // empty")"
                    my_datasets_json="$(my_datasets_in_project)"
                    [[ -n "$my_dset_id" ]] && my_dset_name="$(echo "$my_datasets_json" | jq -r --arg id "$my_dset_id" '.[] | select(.id == $id) | .name // empty')"

                    local csv_map_file="$JL_ROOT/dataset_csv_map.json"
                    local input_csv=""
                    if [[ -n "$my_dset_id" && -f "$csv_map_file" ]]; then
                        input_csv="$(jq -r --arg id "$my_dset_id" '.[$id] // empty' "$csv_map_file")"
                    fi
                    [[ -n "$my_dset_id" ]] && info "Your dataset for this execution: '$my_dset_name' ($my_dset_id)"

                    # The connector writes a BARE NAME here (it addresses files relative to
                    # the workdir root), bash writes an absolute path. Both surfaces share
                    # this one map by design, so resolve a relative entry against the root
                    # before calling it missing. Without this, a dataset uploaded through
                    # the connector could not be resolved by the scripts and the operator
                    # would be told the file "no longer exists" while it sat in the workdir.
                    if [[ -n "$input_csv" && ! -f "$input_csv" && "$input_csv" != /* && -f "$JL_ROOT/$input_csv" ]]; then
                        input_csv="$JL_ROOT/$input_csv"
                    fi

                    if [[ -n "$input_csv" && -f "$input_csv" ]]; then
                        info "Originating CSV (from dataset map): $input_csv"
                    else
                        if [[ -n "$input_csv" ]]; then
                            warn "Map says the CSV was $input_csv but that file no longer exists."
                        elif [[ -n "$my_dset_id" ]]; then
                            warn "No CSV mapping for dataset $my_dset_id. The CSV you provide MUST"
                            warn "  be the EXACT one that was encrypted to create this dataset."
                        fi
                        input_csv="$(pick_data_file "Originating CSV for dataset '${my_dset_name:-?}'" "${JULENNY_INPUT_CSV:-}")"
                        [[ -f "$input_csv" ]] || die "CSV not found: $input_csv"
                        remember_dataset_csv "$my_dset_id" "$input_csv"
                    fi

                    local slots_csv; slots_csv="$(echo "$combine_json" | jq -r '(.significantValues // .nonZeroValues) | keys | join(",")')"
                    echo
                    step "Resolving $non_zero non-zero slot(s) against $input_csv..."
                    # Rehash EXACTLY as encrypt did, using the column choice recorded then. Without
                    # it a subset-encrypted file rehashes over every column, matches nothing, and
                    # reports zero matches with no error anywhere.
                    saved_cols="$(recall_column_choice "$my_dset_id")"
                    if [[ -n "$saved_cols" ]]; then
                        info "Using the column choice recorded at encrypt time: $saved_cols"
                    else
                        # Every encrypt records its choice, 'all' included, so getting here
                        # means this dataset was encrypted somewhere else. Ask rather than
                        # assume: guessing wrong prints "no matches" and looks like an answer.
                        warn "Nothing is recorded about how this dataset was encrypted."
                        warn "  It was encrypted on another machine, or by another tool."
                        warn "  Answer with the SAME columns that were used then, or nothing will match."
                        saved_cols="$(ask_column_choice "$input_name")"
                        [[ -n "$saved_cols" ]] || saved_cols="all"
                    fi
                    RESOLVE_ARGS=(--context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" --slots "$slots_csv"
                                  --input "$input_csv" --function-def "$function_def"
                                  --input-name "$input_name")
                    [[ -n "$saved_cols" ]] && RESOLVE_ARGS+=(--columns "$saved_cols")
                    julenny-toolkit crypto resolve-indicator "${RESOLVE_ARGS[@]}"
                fi
            fi
            ;;
        *)
            warn "Unknown output.layout '$output_layout'. Showing raw combine output."
            echo "$combine_json" | jq .
            ;;
    esac

    echo
    success "Decryption complete. The plaintext answer is shown above."
    echo
    info "If the answer is what you expected: keysetup, encryption, computation, and decryption all worked end-to-end."
}

# ---- large-dataset inputs (signature-table) ---------------------------------------
#
# The Joint Record Overlap for Large Datasets functions encode each party's records into
# signature tables. Three things differ from every other input, and each has its own
# helper so 04-encrypt and the PowerShell twin (lib.ps1) stay in step:
#
#   1. The permission's dataset size ("1K"), confirmed by both parties, names the table
#      settings; this toolkit has them built in. It lives on the PERMISSION, not in the
#      function definition.
#   2. The party's role is its input's POSITION in the definition: first = A, second = B.
#      The two roles fill empty cells with different sentinels, so they can never match.
#   3. What the platform is told is the encoder's `platformReport` and nothing else: a yes/no
#      overflow check and the table's shape, never a record count (zero trust).
#      The full report, with the counts, stays on this machine beside the ciphertext.

# The permission's CONFIRMED dataset size ("1K"), or empty while it has none or it is only proposed.
dataset_size() {
    fetch_permission "${1:-$JULENNY_PERMISSION_ID}" \
        | jq -r 'if .datasetSize.status == "confirmed" then .datasetSize.size else empty end'
}

# A or B, from the input's position in the function definition.
psi_role_for_input() {
    local fn_def="$1" input_name="$2"
    jq -r --arg n "$input_name" \
        '[.inputs[].name] | index($n) | if . == 0 then "A" elif . == 1 then "B" else empty end' \
        "$fn_def"
}

# Encrypt one large-dataset input for the permission's dataset size. Writes the ciphertext
# at <output> and the encoder's full JSON report at <report> (the report stays on this
# machine; only its platformReport is uploaded). A refusal stops here, with the toolkit's
# own plain message.
#
# Usage: psi_encrypt_input <csv> <function-def> <input-name> <joint-pk> <output> <report> [columns]
psi_encrypt_input() {
    local csv="$1" fn_def="$2" input_name="$3" joint_pk="$4" out="$5" report="$6" cols="${7:-}"
    local size role
    # A dataset size the partner has not confirmed yet may still be increased: nothing is
    # encrypted against it until it is (the platform withholds the table settings until then).
    local perm_json size_state
    perm_json="$(fetch_permission "$JULENNY_PERMISSION_ID")"
    size_state="$(jq -r '.datasetSize.status // empty' <<<"$perm_json")"
    if [[ "$size_state" == "proposed" ]]; then
        local proposed; proposed="$(jq -r '.datasetSize.size' <<<"$perm_json")"
        [[ "$(jq -r '.yourRole // empty' <<<"$perm_json")" == "dataConsumer" ]]             && die "Confirm the dataset size first: your partner proposed up to $proposed records."
        die "Waiting for your partner to confirm the dataset size (up to $proposed records). Encryption can start once it's confirmed."
    fi
    size="$(dataset_size)"
    [[ -n "$size" ]] || die "This permission has no dataset size, so this input cannot be encrypted."
    role="$(psi_role_for_input "$fn_def" "$input_name")"
    [[ -n "$role" ]] || die "Input '$input_name' cannot be encrypted for a dataset size."

    local args=(crypto encrypt --function-def "$fn_def" --input-name "$input_name" --input "$csv"
                --joint-public-key "$joint_pk" --output "$out" --role "$role" --json)
    # The dataset size names the table settings, which this toolkit has built in, and lets it
    # refuse a file larger than the size (text E).
    args+=(--dataset-size "$size")
    info "Encrypting '$input_name' for a dataset size of up to $size records..."
    [[ -n "$cols" ]] && args+=(--columns "$cols")
    local rc=0
    julenny-toolkit "${args[@]}" > "$report" || rc=$?
    (( rc == 0 )) || die "The file was not encrypted; the reason is above."
    jq -e '.platformReport' "$report" > /dev/null || die "The encryption report is incomplete. Encrypt the file again."
    success "Encrypted for a dataset size of up to $size records."
}

# PUT one file to a signed URL, bound to the size range it was signed with.
psi_put_file() {
    local url="$1" path="$2" range="$3" code
    code="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "$url" \
        -H "Content-Type: application/octet-stream" \
        ${range:+-H "x-goog-content-length-range: $range"} \
        --upload-file "$path")"
    [[ "$code" == "200" || "$code" == "204" ]] \
        || die "object storage PUT returned HTTP $code for $path (403 here means the file does not match the ${range:-unbounded} bytes the URL was signed for)"
}

# Upload a signature-table input with its platformReport; prints the dataset id.
# Sharded when <output>.manifest.json exists (the encoder writes it only for shards > 1):
# every shard goes through its own signed URL, then the count-free manifest ties them
# into one dataset. The .manifest.local.json beside it holds the counts and is never sent.
#
# Usage: psi_upload_input <output> <report> <dataset-name> <input-name>
psi_upload_input() {
    local out="$1" report="$2" name="$3" input_name="$4"
    local platform_report; platform_report="$(jq -c '.platformReport' "$report")"
    local manifest="$out.manifest.json"

    if [[ -f "$manifest" ]]; then
        local dir shards declared shard_bytes dataset_id="" from=0 resp
        dir="$(dirname "$out")"
        shards="$(jq -r '.shards' "$manifest")"
        declared="$(jq -r '.bytes' "$manifest")"
        shard_bytes="$(jq -c '[.shardFiles | sort_by(.shard)[] | .bytes]' "$manifest")"
        info "Uploading $shards parts ($declared bytes)..." >&2
        while [[ -n "$from" && "$from" != "null" ]]; do
            resp="$(curl_jl POST "/api/fhe-data-upload/upload-url" -H "Content-Type: application/json" \
                --data-binary "$(jq -n --arg n "$name" --arg p "$JULENNY_PERMISSION_ID" --argjson s "$shards" \
                    --argjson d "$declared" --argjson b "$shard_bytes" --argjson f "$from" --arg id "$dataset_id" \
                    '{name: $n, permissionId: $p, shards: $s, declaredBytes: $d, shardBytes: $b, shardFrom: $f}
                     + (if $id == "" then {} else {datasetId: $id} end)')")"
            dataset_id="$(jq -r '.datasetId // empty' <<<"$resp")"
            [[ -n "$dataset_id" ]] || die "The platform did not return an upload link for every part: $resp"
            local n i shard url range file
            n="$(jq '.shardUrls | length' <<<"$resp")"
            for ((i = 0; i < n; i++)); do
                shard="$(jq -r ".shardUrls[$i].shard" <<<"$resp")"
                url="$(jq -r ".shardUrls[$i].uploadUrl" <<<"$resp")"
                range="$(jq -r ".shardUrls[$i].contentLengthRange // empty" <<<"$resp")"
                file="$(jq -r --argjson s "$shard" '.shardFiles[] | select(.shard == $s) | .file' "$manifest")"
                psi_put_file "$url" "$dir/$file" "$range"
            done
            from="$(jq -r '.nextShard // empty' <<<"$resp")"
        done
        resp="$(curl_jl POST "/api/fhe-data-upload/confirm" -H "Content-Type: application/json" \
            --data-binary "$(jq -n --arg id "$dataset_id" --arg n "$name" --arg f "$(basename "$out")" \
                --arg p "$JULENNY_PERMISSION_ID" --arg in "$input_name" --slurpfile m "$manifest" \
                --argjson e "$platform_report" \
                '{datasetId: $id, name: $n, kind: "ciphertext", fileName: $f, permissionId: $p, inputName: $in,
                  retentionDays: 90, shardManifest: $m[0], psiEncoding: $e}')")"
        jq -e '.error' > /dev/null 2>&1 <<<"$resp" && die "Dataset confirm failed: $resp"
        jq -r '.datasetId' <<<"$resp"
        return 0
    fi

    local size; size="$(stat -c%s "$out")"
    if (( size < JL_INLINE_THRESHOLD_BYTES )); then
        local resp
        resp="$(curl_jl POST "/api/fhe-data-upload?permissionId=$JULENNY_PERMISSION_ID" \
            -F "file=@$out" -F "name=$name" -F "inputName=$input_name" -F "psiEncoding=$platform_report")"
        jq -e '.error' > /dev/null 2>&1 <<<"$resp" && die "Dataset upload failed: $resp"
        jq -r '.datasetId' <<<"$resp"
        return 0
    fi

    local resp url dataset_id range
    resp="$(curl_jl POST "/api/fhe-data-upload/upload-url" -H "Content-Type: application/json" \
        --data-binary "$(jq -n --arg n "$name" --arg p "$JULENNY_PERMISSION_ID" '{name: $n, permissionId: $p}')")"
    url="$(jq -r '.uploadUrl // empty' <<<"$resp")"
    dataset_id="$(jq -r '.datasetId // empty' <<<"$resp")"
    range="$(jq -r '.contentLengthRange // empty' <<<"$resp")"
    [[ -n "$url" && -n "$dataset_id" ]] || die "upload-url failed: $resp"
    psi_put_file "$url" "$out" "$range"
    resp="$(curl_jl POST "/api/fhe-data-upload/confirm" -H "Content-Type: application/json" \
        --data-binary "$(jq -n --arg id "$dataset_id" --arg n "$name" --arg f "$(basename "$out")" \
            --arg p "$JULENNY_PERMISSION_ID" --arg in "$input_name" --argjson e "$platform_report" \
            '{datasetId: $id, name: $n, kind: "ciphertext", fileName: $f, permissionId: $p, inputName: $in,
              retentionDays: 90, psiEncoding: $e}')")"
    jq -e '.error' > /dev/null 2>&1 <<<"$resp" && die "Dataset confirm failed: $resp"
    jq -r '.datasetId' <<<"$resp"
}

# The large-dataset count's answer: one total, read for the permission's dataset size.
#
# Usage: psi_combine_count <peer-partial> <my-partial>
psi_combine_count() {
    local peer_partial="$1" my_partial="$2" size answer
    size="$(dataset_size)"
    [[ -n "$size" ]] || die "This permission has no dataset size, so the count cannot be read."
    answer="$(julenny-toolkit crypto combine --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
        --partials "$peer_partial" "$my_partial" --dataset-size "$size" --json | jq -r '.answer')"
    echo
    success "Answer: $answer"
}

# The large-dataset ITEMIZED answer: the rows of this party's own CSV that the other party also
# holds. The result is many ciphertexts: combining writes the decoded masks to a local file, and
# `crypto resolve-rows` rebuilds this party's table from the CSV it encrypted (the placement is a
# function of the record set) and writes the matching rows. Same CSV and column lookups as the
# compact itemized functions: the dataset map first, then ask.
#
# Usage: psi_resolve_itemized <peer-partial> <my-partial> <function-def> <execution-id>
psi_resolve_itemized() {
    local peer_partial="$1" my_partial="$2" fn_def="$3" exec_id="$4"
    local masks="$JL_KEYS_DIR/exec-$exec_id.masks.json" out="$JL_ROOT/exec-$exec_id.matches.csv"
    julenny-toolkit crypto combine --context-spec "$JULENNY_CRYPTO_CONTEXT_SPEC" \
        --partials "$peer_partial" "$my_partial" --out-file "$masks" --json > /dev/null \
        || die "Combining the partial decryptions failed; the reason is above."

    # The result is laid out for the viewer's input: A is the first input, B the second.
    local viewer input_idx input_name
    viewer="$(jq -r '.viewer' "$masks")"
    if [[ "$viewer" == "A" ]]; then input_idx=0; else input_idx=1; fi
    input_name="$(jq -r ".inputs[$input_idx].name" "$fn_def")"

    local exec_doc my_dset_id input_csv="" cols
    exec_doc="$(curl_jl GET "/api/executions/$exec_id")"
    my_dset_id="$(jq -r ".inputDatasetIds[$input_idx] // empty" <<<"$exec_doc")"
    if [[ -n "$my_dset_id" && -f "$JL_ROOT/dataset_csv_map.json" ]]; then
        input_csv="$(jq -r --arg id "$my_dset_id" '.[$id] // empty' "$JL_ROOT/dataset_csv_map.json")"
    fi
    if [[ -n "$input_csv" && ! -f "$input_csv" && "$input_csv" != /* && -f "$JL_ROOT/$input_csv" ]]; then
        input_csv="$JL_ROOT/$input_csv"
    fi
    if [[ -z "$input_csv" || ! -f "$input_csv" ]]; then
        warn "The CSV you provide MUST be the exact one that was encrypted for this dataset."
        input_csv="$(pick_data_file "Originating CSV for input '$input_name'" "${JULENNY_INPUT_CSV:-}")"
        [[ -f "$input_csv" ]] || die "CSV not found: $input_csv"
        [[ -n "$my_dset_id" ]] && remember_dataset_csv "$my_dset_id" "$input_csv"
    fi

    cols="$(recall_column_choice "$my_dset_id")"
    if [[ -z "$cols" ]]; then
        warn "Nothing is recorded about which columns were matched on when this dataset was encrypted."
        warn "  Answer with the SAME columns that were used then, or nothing will match."
        cols="$(ask_column_choice "$input_name")"
        [[ -n "$cols" ]] || cols="all"
    fi

    local args=(crypto resolve-rows --masks "$masks" --input "$input_csv" --function-def "$fn_def"
                --input-name "$input_name" --out-file "$out")
    [[ "$cols" != "all" ]] && args+=(--columns "$cols")
    local size; size="$(dataset_size)"
    [[ -n "$size" ]] || die "This permission has no dataset size, so the matching rows cannot be found."
    args+=(--dataset-size "$size")
    echo
    step "Finding the rows of $input_csv that the other party also holds..."
    julenny-toolkit "${args[@]}" || die "Reading the result against $input_csv failed; the reason is above."
    rm -f "$masks"
    echo
    success "The matching rows are in: $out"
}
