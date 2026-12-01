#!/bin/bash
# Post-collection: audit + sort + feature export for all 7 sessions
# Run as: sudo bash /mnt/c/Users/CypherTeQ/Documents/Projets/adaptive-ddos/run_post_collection.sh

PROJECT="/mnt/c/Users/CypherTeQ/Documents/Projets/adaptive-ddos"
OUTROOT="$PROJECT/artifacts/lstm-lab-collection-v1"

SESSIONS="lab-smoke-benign-01 lab-train-01 lab-train-02 lab-validation-01 lab-validation-02 lab-test-01 lab-test-02"

echo "=== PRE-FLIGHT: clearing stale/incomplete dirs ==="
for SESSION in $SESSIONS; do
    AUDITDIR="$OUTROOT/$SESSION/pcap-audit"
    FEDIR="$OUTROOT/$SESSION/feature-export"

    # pcap-audit: remove only if incomplete (no capture-summary.json = incomplete)
    if [ -d "$AUDITDIR" ] && [ ! -f "$AUDITDIR/capture-summary.json" ]; then
        rm -rf "$AUDITDIR"
        echo "  Cleared incomplete pcap-audit: $SESSION"
    fi

    # feature-export: always clear so build_lstm_bins.py can write fresh
    if [ -d "$FEDIR" ]; then
        rm -rf "$FEDIR"
        echo "  Cleared feature-export: $SESSION"
    fi
done

echo ""
echo "=== PHASE 1: inspect_pcap_archive.py ==="
PHASE1_OK=true
for SESSION in $SESSIONS; do
    AUDITDIR="$OUTROOT/$SESSION/pcap-audit"
    echo ""
    echo "--- audit: $SESSION ---"

    # Skip if audit already complete
    if [ -f "$AUDITDIR/capture-summary.json" ]; then
        echo "SKIP (already complete): $SESSION"
        continue
    fi

    python3 "$PROJECT/ml/data/inspect_pcap_archive.py" \
        --input-dir "$OUTROOT/$SESSION/capture-package" \
        --output-dir "$AUDITDIR"
    RC=$?
    if [ $RC -eq 0 ]; then
        echo "OK: $SESSION"
    else
        echo "FAILED: $SESSION (exit $RC)"
        PHASE1_OK=false
    fi
done

if [ "$PHASE1_OK" = false ]; then
    echo ""
    echo "ERROR: Phase 1 had failures — aborting"
    exit 1
fi

echo ""
echo "=== PHASE 1b: sort_pcap_archive.py (fix WSL2 timestamp regressions) ==="
for SESSION in $SESSIONS; do
    SUMMARY="$OUTROOT/$SESSION/pcap-audit/capture-summary.json"
    REGRESSIONS=$(python3 -c "
import json, sys
d = json.load(open('$SUMMARY'))
print(d['members'][0].get('timestamp_regressions', 0))
" 2>/dev/null)

    if [ "$REGRESSIONS" -gt 0 ] 2>/dev/null; then
        echo ""
        echo "--- sort: $SESSION ($REGRESSIONS regressions) ---"
        python3 "$PROJECT/ml/data/sort_pcap_archive.py" \
            --session-dir "$OUTROOT/$SESSION"
        RC=$?
        [ $RC -eq 0 ] && echo "OK: $SESSION" || { echo "FAILED: $SESSION (exit $RC)"; exit 1; }
    else
        echo "  OK (no regressions): $SESSION"
    fi
done

echo ""
echo "=== PHASE 2: build_lstm_bins.py ==="
for SESSION in $SESSIONS; do
    echo ""
    echo "--- bins: $SESSION ---"
    MANIFEST="$OUTROOT/$SESSION/session-manifest.json"
    if [ ! -f "$MANIFEST" ]; then
        echo "SKIP: no manifest at $MANIFEST"
        continue
    fi
    CMD=$(python3 -c "
import json, shlex
d = json.load(open('$MANIFEST'))
cmd = d.get('post_capture_commands', {}).get('feature_export', [])
if cmd:
    print(shlex.join(cmd))
" 2>/dev/null)
    if [ -z "$CMD" ]; then
        echo "SKIP: no feature_export command in manifest"
        continue
    fi
    echo "CMD: $CMD"
    eval "$CMD"
    RC=$?
    [ $RC -eq 0 ] && echo "OK: $SESSION" || echo "FAILED: $SESSION (exit $RC)"
done

echo ""
echo "=== PHASE 3: reconcile_lstm_session_labels.py ==="
RUNTIME_MAPS="$PROJECT/artifacts/runtime-maps-reconstructed"
for SESSION in $SESSIONS; do
    echo "--- reconcile: $SESSION ---"
    OUTDIR="$OUTROOT/$SESSION/label-export"
    if [ -d "$OUTDIR" ] && [ -f "$OUTDIR/provenance.json" ]; then
        echo "SKIP (already complete): $SESSION"
        continue
    fi
    # Clear incomplete label-export dir
    [ -d "$OUTDIR" ] && rm -rf "$OUTDIR" && echo "  Cleared incomplete label-export: $SESSION"
    python3 "$PROJECT/ml/data/reconcile_lstm_session_labels.py" \
        --manifest "$OUTROOT/$SESSION/session-manifest.json" \
        --runtime-map "$RUNTIME_MAPS/$SESSION-runtime-map.json" \
        --config "$PROJECT/config/lstm-controlled-sessions-v2.json" \
        --groups "$PROJECT/config/lstm-prototype-groups.json" \
        --archive "$OUTROOT/$SESSION/capture-package/capture.zip" \
        --feature-dir "$OUTROOT/$SESSION/feature-export" \
        --output-dir "$OUTDIR" \
        --max-output-bytes $((8 * 1024 * 1024)) \
        --trust-runtime-map
    RC=$?
    [ $RC -eq 0 ] && echo "OK: $SESSION" || { echo "FAILED: $SESSION (exit $RC)"; }
done

echo ""
echo "=== ALL POST-COLLECTION DONE ==="
echo ""
echo "Session output summary:"
for SESSION in $SESSIONS; do
    FE="$OUTROOT/$SESSION/feature-export"
    AUDIT="$OUTROOT/$SESSION/pcap-audit"
    LE="$OUTROOT/$SESSION/label-export"
    FE_FILES=$(find "$FE" -type f 2>/dev/null | wc -l)
    FE_SIZE=$(du -sh "$FE" 2>/dev/null | cut -f1 || echo "MISSING")
    AUDIT_FILES=$(find "$AUDIT" -type f 2>/dev/null | wc -l)
    LE_FILES=$(find "$LE" -type f 2>/dev/null | wc -l)
    LE_OK=$([ -f "$LE/provenance.json" ] && echo "✓" || echo "MISSING")
    echo "  $SESSION: audit=$AUDIT_FILES files, feature-export=$FE_SIZE ($FE_FILES files), label-export=$LE_OK ($LE_FILES files)"
done
