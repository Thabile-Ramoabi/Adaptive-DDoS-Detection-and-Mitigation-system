# Prototype handover

Use a native Linux environment or a Linux VM with Mininet, FRR and tcpdump.
Keep the existing controlled collection topology separate. Do not globally
clean Mininet while another experiment is running.

## Checkout
```sh
git fetch origin
git switch prototype-integration
git pull --ff-only origin prototype-integration
```

Follow routing_lab/README.md for topology setup and startup. In the Mininet
CLI, obtain the current server namespace PID:
```text
py print(net.get('ddos-server').pid)
```
Do not reuse a PID from another machine or previous run.

## Detection
Use the repository Python environment with NumPy, joblib and the model's
compatible scikit-learn version. Obtain trusted weights and scaler from
the model author; do not load untrusted pickle files.
```sh
sudo .venv/bin/python -u network/mininet/routing_lab/live_detection.py --pid SERVER_PID --mode ml --weights /path/to/lstm_weights.npz --scaler /path/to/scaler.pkl
```
Replace placeholders. The existing model loader checks the expected weights
hash. If it fails, confirm the model version with the author; do not bypass
the check. Rules mode is available without model artifacts.

In another terminal:
```sh
.venv/bin/python network/mininet/routing_lab/dashboard.py
```
Open http://127.0.0.1:8080 in the Linux environment.

In Mininet:
```text
py print(net.get('ddos-client').cmd('ping -c 10 -W 1 10.20.1.10'))
```

Record actual model startup, predictions, dashboard and baseline connectivity.
A prediction needs 40 consecutive 50 ms bins; capture is packet-driven,
so idle intervals do not necessarily update immediately.

## Known status
Routing and RTBH were independently tested by Thabile. Live rule-mode
capture and benign output were verified. Dashboard and ML mode have not
yet been runtime validated. The prototype observes the server-facing sd0
interface, not the intended Tier 2 border interfaces. Training/live
feature parity and model accuracy in this topology are not established.
The dashboard is read-only; it does not trigger mitigation. Use the
previously validated lab RTBH procedure independently and record the
results. RTBH discards all traffic to the selected endpoint, not just
malicious packets. Do not claim automatic end-to-end mitigation.
