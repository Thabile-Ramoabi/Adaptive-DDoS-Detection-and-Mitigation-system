#!/bin/bash

PROJECT="/mnt/c/Users/CypherTeQ/Documents/Projets/adaptive-ddos"
cd "$PROJECT"

echo "=== Removing stale runtime map ==="
rm -f artifacts/lstm-mininet-runtime-map.json

echo ""
echo "=== Starting Mininet lab in background ==="
python3 network/mininet/controlled_lab.py &
LAB_PID=$!
echo "Lab PID: $LAB_PID"

echo "Waiting for lab_ready (up to 60s)..."
for i in $(seq 1 60); do
    if [ -f "artifacts/lstm-mininet-runtime-map.json" ]; then
        STATUS=$(python3 -c "import json; d=json.load(open('artifacts/lstm-mininet-runtime-map.json')); print(d.get('status',''))" 2>/dev/null)
        if [ "$STATUS" = "VERIFIED" ]; then
            echo "Lab ready after ${i}s."
            break
        fi
    fi
    sleep 1
done

if ! [ -f "artifacts/lstm-mininet-runtime-map.json" ]; then
    echo "ERROR: Lab did not start. Aborting."
    kill $LAB_PID 2>/dev/null
    exit 1
fi

echo ""
echo "=== Running 4 remaining collection sessions ==="

FAILED_SESSIONS=""
for SESSION in lab-train-02 lab-validation-01 lab-validation-02 lab-test-01; do
    echo ""
    echo "--- $SESSION ---"
    
    python3 ml/data/collect_lstm_namespace_session.py \
        --config config/lstm-controlled-sessions-v2.json \
        --runtime-map artifacts/lstm-mininet-runtime-map.json \
        --session $SESSION \
        --output-root artifacts/lstm-lab-collection-v1 \
        --execute --ack-isolated-lab
    
    RC=$?
    if [ $RC -eq 0 ]; then
        echo "SUCCESS: $SESSION"
    else
        echo "FAILED: $SESSION (exit $RC)"
        FAILED_SESSIONS="$FAILED_SESSIONS $SESSION"
    fi
    sleep 5
done

echo ""
echo "=== DONE ==="
[ -n "$FAILED_SESSIONS" ] && echo "Failed:$FAILED_SESSIONS" || echo "All 4 sessions succeeded."
kill $LAB_PID 2>/dev/null
wait $LAB_PID 2>/dev/null
rm -f artifacts/lstm-mininet-runtime-map.json
echo ""
ls artifacts/lstm-lab-collection-v1/
