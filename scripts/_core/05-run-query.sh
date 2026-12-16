#!/usr/bin/env bash
# Data consumer: trigger the FHE function execution on the platform.
# Shows the run's price + confirmation (credit system), then triggers and
# polls until the execution reaches 'awaiting-release'.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# lib.sh resolves which side of the collaboration this machine is and loads the
# matching side profile, so one copy of this phase serves both. The keysetup role
# (lead/main) and the data role (owner/consumer) are independent, and a permission can
# be created in either direction inside one collaboration.
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
load_session

step "${JL_OUR_LABEL}: trigger FHE function execution"

FUNCTION_DEF="$JL_WORKDIR/function-def.json"
[[ -f "$FUNCTION_DEF" ]] \
    || die "Function-def not found at $FUNCTION_DEF. Re-run 00-init to fetch it."

# -------- Engine selection (multi-engine functions) --------
# We do NOT derive the engine list from the function-def's .supportedEngines:
# that is what the function COULD use in theory, not what THIS account may
# actually run. Instead we check the price engine-agnostically below; the platform's
# /estimate .options[] comes back already filtered to the engines this plan is
# eligible for (GPU only if the plan allows it), each with its own price and
# quoteToken. That drives the menu.
CHOSEN_ENGINE=""
QUOTE_TOKEN=""

info "Fetching declared dataset picks from the platform..."
DECLARED="$(curl_jl GET "/api/fhe-permissions/$JULENNY_PERMISSION_ID/preferred-datasets")"

# Confirm every input the function-def requires has a declaration.
MISSING=""
for input in $(jq -r '.inputs[]?.name // empty' "$FUNCTION_DEF"); do
    if [[ -z "$(echo "$DECLARED" | jq -r --arg n "$input" '.[$n].datasetId // empty')" ]]; then
        MISSING="${MISSING}${MISSING:+, }$input"
    fi
done
if [[ -n "$MISSING" ]]; then
    warn "Function inputs without a declared pick yet: $MISSING"
    warn "Ask the responsible side to run their 04-encrypt for those inputs."
    die "Cannot proceed."
fi

echo
echo "============================================================"
echo " DECLARED DATASET PICKS FOR THIS EXECUTION:"
echo "$DECLARED" | jq -r 'to_entries[] | select(.value != null) |
    "   \(.key):\n       datasetId   = \(.value.datasetId)\n       declaredAt  = \(.value.declaredAt // "?")"'
echo "============================================================"

# -------- Run price + confirmation (credit system) --------
# Every run has a fixed price, set per function (and per dataset size for the
# large-dataset functions). The price check (POST /estimate) returns it per
# engine as priceCredits, the price that is charged (0 for a free self-test),
# plus the balance and a quoteToken that locks the price for 5 minutes. We
# show it, let the operator confirm, and pass the token to /execute. If the
# platform refuses the price check (no price set, not enough credits, an
# expired permission) we show its sentence and stop: the run would be refused
# for the same reason. If it cannot be reached we fall back to a plain
# trigger (the platform still holds the price server-side).
# CRITICAL: /estimate and /execute map inputDatasetIds to function inputs BY
# POSITION, in the function-def's .inputs[] order. Build the array in exactly
# that order. The declared-picks object's key order is arbitrary (declaration
# order), so deriving the array from it directly sends ciphertexts into the
# wrong slots (e.g. plaintext rule_pairs landing in left_indicator).
INPUT_IDS="$(jq -c --argjson dec "$DECLARED" '[.inputs[].name as $n | $dec[$n].datasetId]' "$FUNCTION_DEF")"

# Both /estimate and /execute return {"error":"No remaining executions."} once
# this permission's allowedExecutions are used up. Instead of dying, tell the
# operator to ask the data owner to top up the SAME permission (supported now:
# it increments the existing grant, no new keysetup), then re-check or stop.
is_no_executions() { [[ "$1" == *"No remaining executions"* ]]; }

recheck_or_stop() {
    echo
    warn "This permission has no remaining executions left."
    local allowed
    allowed="$(fetch_permission "$JULENNY_PERMISSION_ID" 2>/dev/null | jq -r '.allowedExecutions // empty')"
    [[ -n "$allowed" ]] && info "  (executions granted so far: $allowed, remaining: 0)"
    info "Ask ${JL_PEER_LABEL} (the data owner) to add more executions to this"
    info "permission ($JULENNY_PERMISSION_ID). It tops up the existing grant -"
    info "no new keysetup and no new permission needed."
    echo
    prompt_for MORE "Have they added more? Re-check now? (y/N)" "N"
    if [[ "${MORE,,}" == "y" ]]; then
        info "Re-checking with the platform..."
        return 0
    fi
    info "No executions added. Stopping. Re-run this script once ${JL_PEER_LABEL} grants more."
    exit 0
}

# What one price-check option costs, in words. priceCredits is the price that is
# charged; freeSelfTest says when that is 0 because the run is a free self-test.
price_words() {
    local i="$1" free price
    free="$( echo "$EST" | jq -r ".options[$i].freeSelfTest // false")"
    price="$(echo "$EST" | jq -r ".options[$i].priceCredits // \"?\"")"
    if [[ "$free" == "true" ]]; then
        printf 'free (your free self-test of this function)'
    else
        printf '%s credits' "$price"
    fi
}

EXEC_ID=""
while [[ -z "$EXEC_ID" ]]; do
    CHOSEN_ENGINE=""
    QUOTE_TOKEN=""
    echo
    info "Checking the price of this run..."
    # Engine-agnostic price check: .options[] returns one entry per engine THIS
    # account may actually run (the platform filters GPU out unless the plan
    # allows it), each with its own price and quoteToken.
    # A refusal comes back as {"error": ...}; only an unreachable platform or a
    # 5xx falls back to '{}'.
    EST="$(JL_CURL_REFUSAL_BODY=1 curl_jl POST "/api/grants/$JULENNY_PERMISSION_ID/estimate" \
            -H "Content-Type: application/json" \
            --data-binary "$(jq -n --argjson ids "$INPUT_IDS" '{inputDatasetIds: $ids}')" \
            2>/dev/null || echo '{}')"

    N_OPTS="$(echo "$EST" | jq -r '(.options | length) // 0' 2>/dev/null || echo 0)"
    if [[ "$N_OPTS" =~ ^[0-9]+$ ]] && (( N_OPTS >= 1 )); then
        # The eligible-engine options drive the menu. One option -> auto-select.
        OPT_IDX=0
        if (( N_OPTS > 1 )); then
            echo
            echo "This function can run on more than one engine available to you:"
            for i in $(seq 0 $(( N_OPTS - 1 ))); do
                e="$(echo "$EST" | jq -r ".options[$i].engine // \"?\"")"
                case "$e" in
                    openfhe-cpu)       label="CPU (OpenFHE)" ;;
                    fideslib-ckks-gpu) label="GPU (FIDESlib, L4)" ;;
                    *)                 label="$e" ;;
                esac
                printf "   [%d] %-18s %-18s %s\n" "$(( i + 1 ))" "$e" "$label" "$(price_words "$i")"
            done
            prompt_for ENG_PICK "Choose engine (1-$N_OPTS)" "1"
            if [[ "$ENG_PICK" =~ ^[0-9]+$ ]] && (( ENG_PICK >= 1 && ENG_PICK <= N_OPTS )); then
                OPT_IDX=$(( ENG_PICK - 1 ))
            fi
        fi
        CHOSEN_ENGINE="$(echo "$EST" | jq -r ".options[$OPT_IDX].engine         // empty")"
        QUOTE_TOKEN="$(  echo "$EST" | jq -r ".options[$OPT_IDX].quoteToken     // empty")"
        FREE="$(        echo "$EST" | jq -r ".options[$OPT_IDX].freeSelfTest   // false")"
        BAL="$(  echo "$EST" | jq -r '.balance.credits     // "?"')"
        AVAIL="$(echo "$EST" | jq -r '.balance.available   // "?"')"
        HELD="$( echo "$EST" | jq -r '.balance.heldCredits // "?"')"
        echo
        echo "   Engine:         ${CHOSEN_ENGINE:-?}"
        if [[ "$FREE" == "true" ]]; then
            echo "   This run is free (your free self-test of this function)."
        else
            echo "   This run costs $(price_words "$OPT_IDX")."
        fi
        echo "   Credit balance: $BAL credits (available: $AVAIL, held: $HELD)"
        echo
        prompt_for PROCEED "Proceed with execution? (Y/n)" "Y"
        if [[ -n "$PROCEED" && "${PROCEED,,}" != "y" ]]; then
            info "Execution cancelled. No credits were held."
            exit 0
        fi
    else
        EST_ERR="$(echo "$EST" | jq -r '.error // ""')"
        if is_no_executions "$EST_ERR"; then
            recheck_or_stop
            continue
        fi
        # A refusal (no price set for this function, not enough credits, an expired
        # permission) is the platform's own sentence. Show it as it comes: the run
        # would be refused too.
        if [[ -n "$EST_ERR" ]]; then
            err "$EST_ERR"
            die "Cannot run."
        fi
        warn "Could not get the price of this run. The platform still holds the run's price when it starts."
    fi

    echo
    info "Triggering execution on permission $JULENNY_PERMISSION_ID..."
    # A refusal comes back as {"error": ...} and is shown below with the
    # platform's sentence.
    if [[ -n "$QUOTE_TOKEN" ]]; then
        RESP="$(JL_CURL_REFUSAL_BODY=1 curl_jl POST "/api/grants/$JULENNY_PERMISSION_ID/execute" \
                -H "Content-Type: application/json" \
                --data-binary "$(jq -n --argjson ids "$INPUT_IDS" --arg tok "$QUOTE_TOKEN" --arg eng "$CHOSEN_ENGINE" '{inputDatasetIds: $ids, quoteToken: $tok} + (if $eng != "" then {engine: $eng} else {} end)')")"
    else
        RESP="$(JL_CURL_REFUSAL_BODY=1 curl_jl POST "/api/grants/$JULENNY_PERMISSION_ID/execute" \
                -H "Content-Type: application/json" \
                --data-binary "$(jq -n --arg eng "$CHOSEN_ENGINE" '(if $eng != "" then {engine: $eng} else {} end)')")"
    fi

    if echo "$RESP" | jq -e '.error' > /dev/null 2>&1; then
        ERR_MSG="$(echo "$RESP" | jq -r '.error // ""')"
        if is_no_executions "$ERR_MSG"; then
            recheck_or_stop
            continue
        fi
        # The quote is a price lock with a 5 minute life, and the clock starts when
        # the price is fetched, not when the operator answers. Thinking time, or a
        # phone call, should not cost the run: go back and re-quote instead of dying.
        if [[ "$ERR_MSG" == *"Quote token has expired"* ]]; then
            echo
            warn "That quote expired while you were deciding (they last 5 minutes)."
            warn "Fetching the price again. Nothing has been charged or held."
            continue
        fi
        # The platform's own sentence says why (for example no price set, or not
        # enough credits, with the amounts). Show it as it comes.
        err "The platform refused the run: ${ERR_MSG:-$RESP}"
        if [[ "$ERR_MSG" == *"has not declared"* ]]; then
            err
            err "That input still needs its owner to run 04-encrypt. Once they do,"
            err "this script can be rerun without changes."
        fi
        die "Cannot proceed."
    fi

    EXEC_ID="$(echo "$RESP" | jq -r '.executionId // empty')"
    [[ -n "$EXEC_ID" ]] || die "No executionId returned. Response: $RESP"
done

success "Execution triggered. ID: $EXEC_ID"

# Persist this cycle's execution id so the viewer flow (06-end-of-cycle) waits for
# THIS execution to be released instead of offering older released ones.
echo "$EXEC_ID" > "$(jl_exec_marker)"

# -------- Poll until awaiting-release --------
wait_start "Polling for execution to complete..."
# A waiting state is said once, and again only when it changes. A finishing state is
# always new, so the dot line is ended before its message too.
last_state=""
while true; do
    EXEC_DOC="$(curl_jl GET "/api/executions/$EXEC_ID")"
    state="$(echo "$EXEC_DOC" | jq -r '.state // "unknown"')"
    if [[ "$state" != "$last_state" ]]; then wait_end; fi
    case "$state" in
        queued|computing)
            if [[ "$state" != "$last_state" ]]; then info "Execution state: $state"; fi
            ;;
        awaiting-release)
            # Who releases follows resultVisibility, not who triggered: the party that
            # does NOT see the result releases, and that can be this machine.
            if am_i_viewer; then
                success "Computation done. Awaiting ${JL_PEER_LABEL}'s partial-decrypt release."
            else
                success "Computation done. This machine releases it next."
            fi
            break
            ;;
        released)
            # The peer's releaser was watching and released between our
            # polls; nothing left to wait for.
            success "Computation done and already released by ${JL_PEER_LABEL}."
            break
            ;;
        succeeded)
            success "Computation done (internal permission; result directly available)."
            break
            ;;
        failed)
            err "Execution failed. Full execution doc:"
            echo "$EXEC_DOC" | jq . >&2
            die "See above for failureReason / error."
            ;;
        *)
            if [[ "$state" != "$last_state" ]]; then warn "Unexpected state: $state"; fi
            ;;
    esac
    last_state="$state"
    wait_dot
    sleep 15
done

echo
if am_i_viewer; then
    info "Next step: ${JL_PEER_LABEL} runs their end-of-cycle (release); then run 06-end-of-cycle here."
else
    info "Next step: run 06-end-of-cycle here to release; ${JL_PEER_LABEL} then reads the result."
fi
