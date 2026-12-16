#!/usr/bin/env bash
# The driver behind ../run.sh. ONE script, BOTH sides, every scenario. Reads the
# active permission's keysetupState from the platform and chains the numbered
# scripts. Fully interactive: it inspects platform state at startup and prompts;
# there are no flags except -h/--help.
#
# Run ../run.sh rather than this directly; it is the documented entry point and this
# file's location is an implementation detail.
#
# Which side we are (data-owner / data-consumer) comes from the PERMISSION, via the
# collaboration's config.env that 00-init writes. lib.sh resolves it and loads the
# matching side profile (peer label, API view, secret-share filename, ...); the only
# per-side behaviour here lives in the branches marked OWNER / CONSUMER.
#
# On a first run there is no permission yet and so no side, which is a normal state and
# not an error. The operator is never asked which side this is, because picking a
# permission answers it.
#
# There is ONE numbered set of phase scripts, not one per role. A set per data role
# would be wrong, because the keysetup role is a separate thing and a permission created
# in the other direction inside the same collaboration makes the two disagree. Each
# phase branches internally on whichever role actually governs it: keysetup role for
# 01, 02, 03 and 04.5; data role for 00-init and 04-encrypt; resultVisibility for
# 06-end-of-cycle.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# lib.sh resolves the side: JULENNY_OUR_SIDE if something set it (a direct run, or a
# test driving both sides from one host), else the active collaboration's config.env,
# else neutral until a permission is picked.
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

is_owner() { [[ "$JULENNY_OUR_SIDE" == "data-owner" ]]; }

# Migrate any pre-refactor workdir into the per-collab layout. No-op if already done.
migrate_legacy_workdir_if_needed

# Resolve the active collab (most recent if multiple) and point our path vars at it.
_jl_run_initial_jk="$(_jl_active_joint_key)"
[[ -n "$_jl_run_initial_jk" ]] && set_active_joint_key "$_jl_run_initial_jk"
unset _jl_run_initial_jk

for arg in "$@"; do
    case "$arg" in
        -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) err "Unknown argument: $arg (this script takes no flags - it asks at startup)"; exit 2 ;;
    esac
done

# Internal mode flags set by the interactive front matter below.
# Captured at the top because "$@" inside a function is the FUNCTION's arguments,
# and offer_another_cycle re-execs this script with its original ones.
JL_ARGV=("$@")
WATCH_MODE=false
NEW_TEST=false
SWITCH=false
ONLY_DECRYPT=false   # consumer-only path

# -------- State-detection helpers --------
peer_has_uploaded() {
    local msg_type="$1"
    local resp; resp="$(get_peer_messages 2>/dev/null || echo '{}')"
    echo "$resp" | jq -e --arg t "$msg_type" '.messages[]? | select(.messageType == $t)' > /dev/null 2>&1
}

execution_in_state() {
    local state="$1"
    local resp; resp="$(curl_jl GET \
        "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=$state&limit=1" \
        2>/dev/null || echo '{}')"
    [[ -n "$(echo "$resp" | jq -r '.executions[0].id // empty')" ]]
}

# State of the most recently triggered execution (defined for BOTH sides; without
# it the owner's menu would always show "none").
latest_execution_state() {
    local resp; resp="$(curl_jl GET \
        "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?limit=1" \
        2>/dev/null || echo '{}')"
    echo "$resp" | jq -r '.executions[0].state // empty'
}

# Has this machine already finished its part of the latest released execution?
#
# Which file proves that depends on which flow this side runs, and that is set by
# resultVisibility, not by owner/consumer. The viewer writes my-partial-<id>.bin;
# the releaser writes releaser-partial-<id>.bin. Checking only the viewer's file
# left the consumer-as-releaser case (resultVisibility: dataOwner) believing a
# cycle was still live, so it skipped the trigger and sat in the releaser flow
# waiting for an execution nobody would create, while the owner waited for the
# same execution. Either marker means this cycle is done here.
latest_released_decrypted() {
    local resp; resp="$(curl_jl GET \
        "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=released&limit=1" \
        2>/dev/null || echo '{}')"
    local id; id="$(echo "$resp" | jq -r '.executions[0].id // empty')"
    [[ -n "$id" ]] || return 1
    [[ -f "$JL_KEYS_DIR/my-partial-$id.bin" ]] && return 0
    [[ -f "$JL_KEYS_DIR/releaser-partial-$id.bin" ]]
}

# Pin the newest released execution that has NOT been decrypted on this machine,
# writing it to the same last_exec_id marker the consumer side uses. viewer_flow
# already honours that marker and waits for that specific execution, so this is
# how the owner-as-viewer asks for the NEXT cycle rather than the stale one.
# Returns non-zero while every released execution has already been revealed here.
pin_next_undecrypted_execution() {
    local resp id
    resp="$(curl_jl GET \
        "/api/fhe-permissions/$JULENNY_PERMISSION_ID/executions?state=released" \
        2>/dev/null || echo '{}')"
    for id in $(echo "$resp" | jq -r '.executions[]?.id'); do
        if [[ ! -f "$JL_KEYS_DIR/my-partial-$id.bin" \
              && ! -f "$JL_KEYS_DIR/releaser-partial-$id.bin" ]]; then
            echo "$id" > "$(jl_exec_marker)"
            return 0
        fi
    done
    return 1
}

# -------- Gate (wait or exit) --------
gate() {
    local description="$1"
    local check_fn="$2"
    if $check_fn; then return 0; fi
    if $WATCH_MODE; then
        wait_start "Watching: $description"
        # The first check above already failed.
        while true; do
            wait_dot
            sleep 15
            if $check_fn; then break; fi
        done
        wait_end
        success "$description satisfied."
        return 0
    fi
    echo
    info "Waiting for: $description"
    info "Rerun this script when ${JL_PEER_LABEL} is done (or use watch mode to poll here)."
    exit 0
}

# -------- Peer-state check fns --------
# We always gate on the PEER's bundle uploads. The LEAD publishes pk-share as bundle 1;
# the MAIN publishes relin-round1-continue. Each side waits for the other's bundle-1
# message type; bundle 2 is the same message type both ways.
#
# This branches on the KEYSETUP role, not the DATA role: the two give the same answer
# only while the roles agree. On a permission created in the other direction the data
# role would wait for the message type this machine had itself just published, and look
# for its own key share under the other half's filename.
#
# An additive-only function (requiredEvalKeys: []) has no relin exchange at all, so
# bundle 1 is just the pk-share pair and there is no bundle 2. Waiting for
# relin-round1-continue there hangs forever: the platform goes straight to
# awaiting-finalization and refuses further messages.
#
# Recomputed after 00-init, because on a first run neither the function-def nor the
# keysetup role is known yet. Kept in one function so the two calls cannot drift.
resolve_bundle_markers() {
    if function_requires_relin_keys; then
        JL_NEEDS_RELIN=1
    else
        JL_NEEDS_RELIN=0
    fi

    # A bundle is done when its LAST round is on the platform, not when a local file exists:
    # a file appears halfway through a bundle, so trusting it would take a crash after it
    # for a finished bundle and skip that bundle for good.
    if i_am_keysetup_lead; then
        if (( JL_NEEDS_RELIN )); then
            PEER_BUNDLE1_TYPE="relin-round1-continue"
        else
            PEER_BUNDLE1_TYPE="pk-share"
        fi
        OWN_BUNDLE1_ROUND=1
        (( JL_NEEDS_RELIN )) && OWN_BUNDLE1_ROUND=2
        function_requires_sum_keys && OWN_BUNDLE1_ROUND=5
    else
        PEER_BUNDLE1_TYPE="pk-share"
        OWN_BUNDLE1_ROUND=1
        (( JL_NEEDS_RELIN )) && OWN_BUNDLE1_ROUND=3
        function_requires_sum_keys && OWN_BUNDLE1_ROUND=6
    fi
    OWN_BUNDLE2_ROUND=4
}
resolve_bundle_markers
peer_did_bundle1() { peer_has_uploaded "$PEER_BUNDLE1_TYPE"; }
peer_did_bundle2() { peer_has_uploaded "relin-round2"; }

# -------- Do these scripts belong to the installed toolkit? --------
# The scripts are copied out of the package into a folder the user owns, so an upgrade
# replaces the toolkit but leaves this copy as it was, and an older copy can call
# options the new toolkit no longer has. The helper that copies them records the toolkit
# version they came with; a folder without that record is the source tree, not a copy.
_scripts_root="$(dirname "$SCRIPT_DIR")"
if [[ -f "$_scripts_root/.toolkit-version" ]]; then
    _came_with="$(tr -d '\r\n ' < "$_scripts_root/.toolkit-version")"
    _installed="$(julenny-toolkit --version 2>/dev/null | awk '{print $NF}' | tr -d '\r' || true)"
    if [[ -n "$_came_with" && -n "$_installed" && "$_came_with" != "$_installed" ]]; then
        warn "These scripts came with toolkit $_came_with, but toolkit $_installed is installed."
        warn "Older scripts can call options the installed toolkit no longer has. Copy them again:"
        warn "    julenny-toolkit-scripts --dest $_scripts_root --force"
    fi
fi

# -------- Interactive front matter --------
SESSION_EXISTS=false
CURRENT_PERM=""
CURRENT_FN=""
LATEST_STATE=""
if [[ -f "$JL_CONFIG" ]]; then
    SESSION_EXISTS=true
    # shellcheck disable=SC1090
    source "$JL_CONFIG"
    CURRENT_PERM="${JULENNY_PERMISSION_ID:-}"
    if [[ -f "$JL_WORKDIR/function-def.json" ]]; then
        CURRENT_FN="$(jq -r '.slug // "?"' "$JL_WORKDIR/function-def.json") v$(jq -r '.version // "?"' "$JL_WORKDIR/function-def.json")"
    fi
    # The dataset size a large-dataset permission was set up for, beside its function.
    CURRENT_SIZE="$(permission_size_text)"
    if [[ -n "$CURRENT_SIZE" ]]; then CURRENT_FN="${CURRENT_FN:-unknown}, size: $CURRENT_SIZE"; fi
    LATEST_STATE="$(latest_execution_state 2>/dev/null || echo "")"
    [[ -z "$LATEST_STATE" ]] && LATEST_STATE="none"
fi

# Re-entry from "wait for another cycle" at the end of a previous run. The answers
# are already known, so skip the menu entirely rather than asking the operator to
# retype them: same permission, a new cycle, still watching.
if [[ "${JL_NEXT_CYCLE:-}" == "1" ]]; then
    NEW_TEST=true
    WATCH_MODE=true
    unset JL_NEXT_CYCLE
    step "${JL_OUR_LABEL}: next test cycle on the same permission"
fi

if [[ "${NEW_TEST}" != "true" ]]; then
echo
echo "============================================================"
# Always a neutral heading. The side is decided per PERMISSION, and this menu comes
# before any is picked: the loaded side is the current permission's, so a heading built
# from it could name the wrong side for the permission about to be picked. The side is
# shown on the current permission's line instead, where it is true for that permission.
echo " JULENNY RUN: what would you like to do?"
echo "============================================================"
# Which platform and which working folder this run uses, before anything else. One copy
# of the scripts can serve several working folders (one per platform), chosen by a saved
# setting or JULENNY_WORKDIR, so the folder alone does not say which platform you are on.
# The platform is the open collaboration's own; with none open yet it is the one a new
# setup would use.
echo " Platform:           ${JULENNY_API_BASE:-https://julenny.net}"
echo " Working folder:     $JL_ROOT"
if $SESSION_EXISTS; then
    if (( JL_SIDE_KNOWN )); then
        echo " Current permission: ${CURRENT_PERM:-?} (you: ${JL_OUR_LABEL}, ${JL_ROLE_LABEL})"
    else
        echo " Current permission: ${CURRENT_PERM:-?}"
    fi
    echo " Current function:   ${CURRENT_FN:-unknown}"
    echo " Latest exec state:  $LATEST_STATE"
    echo "------------------------------------------------------------"
    echo
    echo " 1) Continue the current cycle on this permission"
    if is_owner; then
        echo "    (resume whichever phase isn't done: keysetup, encrypt,"
        echo "     or release after ${JL_PEER_LABEL} triggers)."
    else
        echo "    (resume whichever phase isn't done: keysetup, encrypt,"
        echo "     trigger execution, or decrypt)."
    fi
    echo
    echo " 2) Start a NEW test cycle on this permission (keysetup reused)"
    echo
    echo " 3) Switch to a different permission or collaboration"
    echo
    if is_owner; then
        echo " 4) Quit"
        echo
        case "$LATEST_STATE" in
            awaiting-release|computing|queued) DEFAULT_ACTION="1" ;;
            released)                          DEFAULT_ACTION="2" ;;
            none|"")                           DEFAULT_ACTION="2" ;;
            *)                                 DEFAULT_ACTION="1" ;;
        esac
        MAX_ACTION=4
    else
        echo " 4) Just decrypt the latest released execution"
        echo
        echo " 5) Quit"
        echo
        case "$LATEST_STATE" in
            released)                          DEFAULT_ACTION="4" ;;
            awaiting-release|computing|queued) DEFAULT_ACTION="1" ;;
            none|"")                           DEFAULT_ACTION="2" ;;
            *)                                 DEFAULT_ACTION="1" ;;
        esac
        MAX_ACTION=5
    fi
else
    echo " No collaboration is open on this machine yet."
    echo
    echo " 1) Start: choose one of your collaborations and permissions, or create a new one"
    echo
    echo " 2) Quit"
    echo
    MAX_ACTION=2
    DEFAULT_ACTION="1"
fi

while true; do
    prompt_for ACTION "Choose (1-$MAX_ACTION)" "$DEFAULT_ACTION"
    if [[ "$ACTION" =~ ^[1-${MAX_ACTION}]$ ]]; then break; fi
    warn "Invalid choice: '$ACTION' (must be 1-$MAX_ACTION). Try again."
done

case "$ACTION" in
    1) ;;  # continue / first-time setup
    2)
        if $SESSION_EXISTS; then NEW_TEST=true; else info "Exiting."; exit 0; fi
        ;;
    3) SWITCH=true ;;
    4)
        if is_owner; then info "Exiting."; exit 0; else ONLY_DECRYPT=true; fi
        ;;
    5)
        if ! is_owner; then info "Exiting."; exit 0; else die "Invalid choice: $ACTION"; fi
        ;;
    *) die "Invalid choice: $ACTION" ;;
esac

echo
echo " Watch mode polls the platform until each peer-dependent phase is"
echo " satisfied. Without it, the script exits at the first wait and you"
echo " re-run when the peer is done."
prompt_for WATCH "Use watch mode? (Y/n)" "Y"
if [[ "${WATCH,,}" == "y" || -z "$WATCH" ]]; then
    WATCH_MODE=true
fi
fi  # end of the interactive front matter (skipped on a next-cycle re-entry)

# Switch clears the active-collab pointer so 00-init's picker re-runs. Per-collab
# state for the previous collab is preserved on disk under $JL_COLLABS_DIR/.
if $SWITCH; then
    info "Switching collab: clearing $JL_CURRENT_FILE."
    info "  Previous collab's state remains on disk under $JL_COLLABS_DIR/"
    rm -f "$JL_CURRENT_FILE"
    JL_WORKDIR=""; JL_CONFIG=""; JL_KEYS_DIR=""; JL_ENV_DIR=""; JL_PEER_DIR=""
    # The previous permission's side goes with it: until the next one is picked this
    # machine has no side, and 00-init (its own process) would otherwise inherit the
    # exported one and label the whole setup with it.
    _jl_load_neutral_side
    export JULENNY_OUR_SIDE
fi

# -------- Main dispatch --------

# Phase 1: ensure config exists.
if [[ ! -f "$JL_CONFIG" ]]; then
    if (( JL_SIDE_KNOWN )); then step "${JL_OUR_LABEL}: initial session setup"; else step "Initial session setup"; fi
    while true; do
        "$SCRIPT_DIR/00-init.sh"
        # 00-init runs in its own process and may have selected a DIFFERENT collaboration
        # than the one this shell resolved at startup; it records the choice in the CURRENT
        # pointer. Drop the cached paths so load_session re-reads it. Without this the shell
        # keeps the stale path and dies looking for the previous collaboration's config,
        # even though the new one was just written.
        JL_WORKDIR=""; JL_CONFIG=""; JL_KEYS_DIR=""; JL_ENV_DIR=""; JL_PEER_DIR=""
        # 00-init also ends without a selection when there is no collaboration yet and the
        # operator declines to create one. Check the CURRENT pointer itself, not the
        # most-recent-collaboration fallback, which would pick some other collaboration.
        if [[ -f "$JL_CURRENT_FILE" && -f "$JL_COLLABS_DIR/$(cat "$JL_CURRENT_FILE")/config.env" ]]; then
            break
        fi
        echo
        info "No collaboration is selected yet."
        echo "  1) Look again"
        echo "  2) Exit"
        while true; do
            prompt_for NEXT_MOVE "Choose 1 or 2" "1"
            case "$NEXT_MOVE" in
                1|2) break ;;
                *) warn "Invalid choice: '$NEXT_MOVE' (must be 1 or 2). Try again." ;;
            esac
        done
        [[ "$NEXT_MOVE" == "2" ]] && exit 0
    done
fi
load_session

# Re-fetch the function-def (mutable per slug/version); fails softly offline.
refresh_function_def

# Recomputed here, AFTER 00-init has fetched the function definition AND written the
# keysetup role to config.env. Both inputs are unknown before phase 1.
#
# The values from the first call are decided before phase 1, when a first run has no
# function-def.json at all, so neither side is reading anything real: bash defaulted to
# "no relin" and PowerShell to "relin needed". On a first run of a relin function the
# consumer therefore skipped bundle 2 entirely and walked on to the dataset phase, while
# the owner sat waiting for a relin-round2 that was never coming. The two halves
# disagreeing made it look like a peer problem.
resolve_bundle_markers

# Consumer-only shortcut: skip everything and just decrypt the latest released
# execution. 06-end-of-cycle is self-contained (polls the platform, picks if many).
if $ONLY_DECRYPT; then
    step "${JL_OUR_LABEL}: decrypt latest released execution"
    "$SCRIPT_DIR/06-end-of-cycle.sh"
    exit 0
fi

# Show which permission + function this run will use.
if [[ -f "$JL_WORKDIR/function-def.json" ]]; then
    FN_SLUG="$(   jq -r '.slug    // "?"' "$JL_WORKDIR/function-def.json")"
    FN_VERSION="$(jq -r '.version // "?"' "$JL_WORKDIR/function-def.json")"
    FN_DESC="$(   jq -r '.description // ""' "$JL_WORKDIR/function-def.json")"
    echo
    echo "============================================================"
    echo " CURRENT PERMISSION / FUNCTION FOR THIS RUN:"
    echo "   Permission ID : $JULENNY_PERMISSION_ID"
    echo "   Function      : $FN_SLUG v$FN_VERSION"
    RUN_SIZE="$(permission_size_text)"
    if [[ -n "$RUN_SIZE" ]]; then echo "   Dataset size  : $RUN_SIZE"; fi
    if [[ -n "$FN_DESC" ]]; then
        echo "   Description   : $FN_DESC" | fold -s -w 72 | sed '2,$s/^/                   /'
    fi
    echo "   (To use a different permission/function: switch at startup.)"
    echo "============================================================"
    echo
fi

# Phase 2: keysetup, driven by platform state.
KS_STATE="$(fetch_permission_state)"
info "Permission keysetup state (platform-reported): $KS_STATE"

case "$KS_STATE" in
    abandoned|failed-keysetup)
        die "Keysetup is in state '$KS_STATE'. Needs operator decision (retry or recreate) via the web UI."
        ;;
    complete)
        # Joint key completed by a prior keysetup pair. We can skip bundles ONLY
        # if THIS machine has its local secret share - otherwise the end-of-cycle
        # crypto would fail.
        if [[ ! -f "$JL_KEYS_DIR/$JL_SECRET_SHARE_FILE" ]]; then
            err "Joint key is complete on the platform, but this machine is missing"
            err "  $JL_KEYS_DIR/$JL_SECRET_SHARE_FILE"
            err "That secret share was produced by the original keysetup. Without it, this"
            err "machine can't contribute partial decryptions, so we can't proceed."
            echo
            err "Recovery: restore your working folder from the machine that participated in"
            err "the keysetup, or create a NEW collaboration so a fresh keysetup generates"
            err "a new secret share on this machine."
            die "Cannot proceed."
        fi
        # The joint key exists, but it may have been built for a function needing FEWER
        # evaluation keys than this permission's function needs. Skipping the bundles then
        # left the run to fail much later, at finalize, asking for a local file that was
        # never made and telling the operator to re-run a phase that would skip again.
        #
        # A collaboration is not limited by the scope of its first permission, so the rounds
        # for whatever it still lacks are run here. The phases are re-runnable now: they reuse
        # this machine's existing key share instead of generating over it, and every round
        # already submitted is idempotent on the platform.
        MISSING_EVAL_KEYS="$(get_missing_eval_keys)"
        if [[ -n "$MISSING_EVAL_KEYS" ]]; then
            warn "This collaboration is missing: $MISSING_EVAL_KEYS"
            warn "Its joint key was built for a function that did not need it."
            info "Running the extra key-setup rounds. Both sides have to do this."
            echo
            # No gate is added here on purpose. The waits already exist inside the phases:
            # the consumer's 01 waits for the owner's sum-round1 before deriving its own, and
            # 03 waits for the peer's sum-round1-continue before combining. Adding another
            # wait outside them would be a second opinion about the same thing.
            step "${JL_OUR_LABEL}: key-setup rounds for $MISSING_EVAL_KEYS"
            "$SCRIPT_DIR/01-keysetup-1.sh"
            step "${JL_OUR_LABEL}: finalize the added key"
            "$SCRIPT_DIR/03-finalize-keysetup.sh"
        else
            info "Joint key is already complete (reused or finalized). Skipping bundles."
        fi
        ;;
    pending-keysetup|in-progress)
        # Ordering is by KEYSETUP role, not by data role: the lead goes first because
        # its contributions depend on nothing, and the main chains on them.
        if i_am_keysetup_lead; then
            # Lead: publish bundle 1, wait for main's bundle 1, publish bundle 2, wait.
            if ! round_published "$OWN_BUNDLE1_ROUND"; then
                step "${JL_OUR_LABEL}: keysetup bundle 1"
                "$SCRIPT_DIR/01-keysetup-1.sh"
            fi
            gate "${JL_PEER_LABEL} to complete bundle 1 ($PEER_BUNDLE1_TYPE)" peer_did_bundle1
            if (( JL_NEEDS_RELIN )); then
                if ! round_published "$OWN_BUNDLE2_ROUND"; then
                    step "${JL_OUR_LABEL}: keysetup bundle 2"
                    "$SCRIPT_DIR/02-keysetup-2.sh"
                fi
                gate "${JL_PEER_LABEL} to complete bundle 2 (relin-round2)" peer_did_bundle2
            fi
        else
            # Main: wait for lead's bundle 1, publish, wait for bundle 2, publish.
            if ! round_published "$OWN_BUNDLE1_ROUND"; then
                gate "${JL_PEER_LABEL} to publish bundle 1 (pk-share)" peer_did_bundle1
                step "${JL_OUR_LABEL}: keysetup bundle 1"
                "$SCRIPT_DIR/01-keysetup-1.sh"
            fi
            if (( JL_NEEDS_RELIN )); then
                if ! round_published "$OWN_BUNDLE2_ROUND"; then
                    gate "${JL_PEER_LABEL} to publish bundle 2 (relin-round2)" peer_did_bundle2
                    step "${JL_OUR_LABEL}: keysetup bundle 2"
                    "$SCRIPT_DIR/02-keysetup-2.sh"
                fi
            fi
        fi
        KS_STATE="$(fetch_permission_state)"
        info "Permission keysetup state (after bundles): $KS_STATE"
        ;;
    *)
        warn "Unrecognized keysetupState: '$KS_STATE'. Proceeding optimistically."
        ;;
esac

# If the state is STILL in-progress after our bundles, the peer owes a round. Falling
# through from here would run phase 4.5 with no joint public key, which it cannot refetch
# (the platform has none until finalize), so it would 404 on a loop that looks like a
# platform fault. Wait for the peer here instead, where the message says who we are
# waiting for.
if [[ "$KS_STATE" == "pending-keysetup" || "$KS_STATE" == "in-progress" ]]; then
    peer_finished_rounds() {
        local st
        st="$(fetch_permission | jq -r '.keysetupState // empty')"
        [[ "$st" == "awaiting-finalization" || "$st" == "complete" ]]
    }
    gate "${JL_PEER_LABEL} to finish their remaining keysetup rounds" peer_finished_rounds
    KS_STATE="$(fetch_permission | jq -r '.keysetupState // empty')"
    info "Permission keysetup state (after peer): $KS_STATE"
fi

# Phase 3: finalize after a fresh keysetup. A permission that is already complete has
# nothing to finalize: it runs on the keys the collaboration holds, and a missing key was
# finalized above with its own rounds. Finalizing every complete permission dates from when
# keys were recorded per permission; it registered keys nobody needed and then waited on a
# partner who had nothing to do.
if [[ "$KS_STATE" == "awaiting-finalization" ]]; then
    step "${JL_OUR_LABEL}: finalize keysetup"
    "$SCRIPT_DIR/03-finalize-keysetup.sh"
fi

# Keysetup is finished, so the platform now knows what every public key should be. Check
# the copies on this machine before anything is encrypted or computed with them. Placed
# here because it is the first moment the comparison is possible and the last one before
# the keys are used. A stale key found any later costs a whole run, and can go unnoticed
# for far longer than that.
step "${JL_OUR_LABEL}: check local keys against the platform"
verify_local_keys

# Phase 4: encrypt + upload/declare local dataset(s).
# Gate on whether THIS permission's required inputs (for OUR role) are all
# declared - NOT on a project-wide dataset count. In a multi-function collab,
# datasets declared for one permission must not suppress the upload/declare
# step for a DIFFERENT permission that shares the same project (that bug left
# a new-function permission with no declared inputs and hung the trigger).
case "$JULENNY_OUR_SIDE" in
    data-owner)    MY_FN_ROLE="dataOwner" ;;
    data-consumer) MY_FN_ROLE="queryAnalyst" ;;
    *) die "Unknown JULENNY_OUR_SIDE='$JULENNY_OUR_SIDE'" ;;
esac
mapfile -t MY_INPUT_NAMES < <(jq -r --arg r "$MY_FN_ROLE" \
    '.inputs[]? | select(.role == $r) | .name' "$JL_WORKDIR/function-def.json")
DECLARED_JSON="$(curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID/preferred-datasets")"
UNDECLARED=()
for in_name in "${MY_INPUT_NAMES[@]}"; do
    if [[ -z "$(echo "$DECLARED_JSON" | jq -r --arg n "$in_name" '.[$n].datasetId // empty')" ]]; then
        UNDECLARED+=("$in_name")
    fi
done

# Re-declare this side's inputs for a fresh cycle. Phase 4 runs BEFORE phase 5, so a
# "start a new test cycle?" answered down in phase 5 would otherwise trigger over
# whatever was already declared and never ask which datasets to use - the same words as
# menu option 2 but quietly different behaviour. Every phase-5 path that turns NEW_TEST
# on calls this first, so both routes into a new cycle ask the same question.
new_cycle_datasets() {
    if (( ${#MY_INPUT_NAMES[@]} == 0 )); then
        info "Function declares no inputs for ${JL_OUR_LABEL}'s role ($MY_FN_ROLE); nothing to upload."
        return 0
    fi
    step "${JL_OUR_LABEL}: encrypt and upload dataset (new test cycle)"
    JULENNY_NEW_TEST=1 "$SCRIPT_DIR/04-encrypt.sh"

    # Rotation indices are derived from the DECLARED plaintext data, so re-declaring can
    # invalidate the rotation keys and reopen rotation keysetup on the platform. This
    # rewind is called from phase 5, which is past 4.5, so without re-running it the side
    # that rewound never re-contributes and both sides deadlock on awaiting-contributions
    # while the peer waits for a contribution that is never coming. 4.5 is a no-op when
    # the function declares no rotation, and idempotent when nothing changed.
    step "${JL_OUR_LABEL}: rotation key augmentation (after re-declaring datasets)"
    "$SCRIPT_DIR/04.5-rotation-keysetup.sh"
}

# A run drives ONE cycle and then exits, so the side that finishes first is gone by the
# time the peer starts the next one - which is how "start a new cycle" on one machine
# left the other showing the previous cycle's answer. In watch mode, offer to stay and
# run another. Re-exec rather than loop: 00-init and the keysetup phases are idempotent
# and cheap, and re-entering from the top is exactly what the operator does by hand.
offer_another_cycle() {
    $WATCH_MODE || return 0
    echo
    prompt_for AGAIN "Wait for another test cycle on this permission? (y/N)" "N"
    [[ "${AGAIN,,}" == "y" ]] || return 0
    echo
    info "Starting another cycle on the same permission."
    JL_NEXT_CYCLE=1 exec "$0" "${JL_ARGV[@]}"
}

if (( ${#MY_INPUT_NAMES[@]} == 0 )); then
    info "Function declares no inputs for ${JL_OUR_LABEL}'s role ($MY_FN_ROLE); nothing to upload."
elif $NEW_TEST; then
    step "${JL_OUR_LABEL}: encrypt and upload dataset (new test cycle)"
    JULENNY_NEW_TEST=1 "$SCRIPT_DIR/04-encrypt.sh"
elif (( ${#UNDECLARED[@]} > 0 )); then
    step "${JL_OUR_LABEL}: declare/upload dataset(s) for this permission"
    info "Inputs not yet declared for this permission: ${UNDECLARED[*]}"
    info "(Pick an existing dataset to reuse it, or 'u' to upload a fresh one.)"
    "$SCRIPT_DIR/04-encrypt.sh"
else
    info "All of ${JL_OUR_LABEL}'s inputs are already declared for this permission. Skipping upload."
fi

# Phase 4.5: rotation key augmentation. No-op unless the function-def declares
# requiredEvalKeys including rotation; the script decides.
step "${JL_OUR_LABEL}: rotation key augmentation (if required by function)"
"$SCRIPT_DIR/04.5-rotation-keysetup.sh"

# Phase 5: end-of-cycle. The end-of-cycle script (06-end-of-cycle, one for both sides)
# dispatch internally on resultVisibility (releaser_flow / viewer_flow). The
# difference here is structural: the consumer triggers the execution; the owner
# does not, it waits for the consumer's trigger and then releases.
if is_owner; then
    if execution_in_state "released" && ! execution_in_state "awaiting-release" && am_i_releaser; then
        if ! $NEW_TEST; then
            info "Latest execution is already released."
            prompt_for ACTION "Wait for a new test cycle to be triggered by ${JL_PEER_LABEL}? (y/N)" "N"
            if [[ "${ACTION,,}" != "y" ]]; then
                info "Exiting. (Start a new test cycle next time to skip this prompt.)"
                exit 0
            fi
            NEW_TEST=true
            new_cycle_datasets
        fi
        info "Waiting for ${JL_PEER_LABEL} to trigger a new execution..."
    elif ! $NEW_TEST && ! am_i_releaser \
         && execution_in_state "released" && ! execution_in_state "awaiting-release" \
         && latest_released_decrypted; then
        # Owner-as-viewer (resultVisibility: dataOwner). The branch above only covers
        # the owner when it is the RELEASER, so with no guard here the viewer flow
        # picked up the previous cycle's released execution and revealed its answer
        # again. That reads exactly like a fresh pass, which is how a replayed CPU
        # answer could be recorded as a GPU one. The consumer path has had the
        # equivalent check all along.
        info "Latest released execution is already decrypted on this machine."
        prompt_for ACTION "Wait for a new test cycle to be triggered by ${JL_PEER_LABEL}? (y/N)" "N"
        if [[ "${ACTION,,}" != "y" ]]; then
            info "Exiting. (Start a new test cycle next time to skip this prompt.)"
            exit 0
        fi
        NEW_TEST=true
        new_cycle_datasets
        info "Waiting for ${JL_PEER_LABEL} to trigger a new execution..."
        gate "a new execution to be released by ${JL_PEER_LABEL}" pin_next_undecrypted_execution
    fi
    step "${JL_OUR_LABEL}: end-of-cycle (resultVisibility: $JULENNY_RESULT_VISIBILITY)"
    "$SCRIPT_DIR/06-end-of-cycle.sh"
    echo
    success "All ${JL_OUR_LABEL} phases done."
    offer_another_cycle
else
    # Consumer: trigger a new execution if needed, then decrypt.
    ANY_EXEC=false
    if execution_in_state "awaiting-release" \
           || execution_in_state "released" \
           || execution_in_state "computing" \
           || execution_in_state "queued"; then
        ANY_EXEC=true
    fi

    NEED_TRIGGER=false
    if ! $ANY_EXEC; then
        NEED_TRIGGER=true
    elif $NEW_TEST; then
        info "New test cycle: triggering a fresh execution even though prior ones exist."
        NEED_TRIGGER=true
    elif latest_released_decrypted; then
        info "Latest released execution is already decrypted on this machine."
        prompt_for ACTION "Start a new test cycle (trigger a fresh execution)? (y/N)" "N"
        if [[ "${ACTION,,}" == "y" ]]; then
            NEW_TEST=true
            new_cycle_datasets
            NEED_TRIGGER=true
        else
            info "Exiting. (Start a new test cycle next time to skip this prompt.)"
            exit 0
        fi
    fi

    if $NEED_TRIGGER; then
        gate "all function inputs to be declared by both sides" all_required_inputs_declared
        step "${JL_OUR_LABEL}: trigger function execution"
        "$SCRIPT_DIR/05-run-query.sh"
    fi

    step "${JL_OUR_LABEL}: end-of-cycle (resultVisibility: $JULENNY_RESULT_VISIBILITY)"
    "$SCRIPT_DIR/06-end-of-cycle.sh"
    echo
    if am_i_viewer; then
        success "All ${JL_OUR_LABEL} phases done. Answer is above."
    else
        success "All ${JL_OUR_LABEL} phases done. Released; only ${JL_PEER_LABEL} can read the result."
    fi
    offer_another_cycle
fi
