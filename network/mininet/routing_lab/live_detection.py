#!/usr/bin/env python3
"""Isolated routing lab observation; rules are not ML predictions."""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from network.mininet.ml_inference import (
    BinAccumulator, InferenceHarness, LSTM_FEATURES, load_model,
    load_scaler, DEFAULT_WEIGHTS_PATH, DEFAULT_SCALER_PATH,
    _pcap_records, _tcpdump_command,
)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--pid", type=int, required=True)
    p.add_argument("--mode", choices=["rules", "ml"], default="rules")
    p.add_argument("--threshold-pps", type=float, default=100)
    p.add_argument("--weights", type=Path, default=DEFAULT_WEIGHTS_PATH)
    p.add_argument("--scaler", type=Path, default=DEFAULT_SCALER_PATH)
    p.add_argument("--log", type=Path, default=Path("/tmp/ddos-live.jsonl"))
    a = p.parse_args()
    target = "10.20.1.10"
    iface = "sd0"
    if a.pid <= 1 or a.threshold_pps <= 0:
        p.error("Invalid PID or threshold")
    address = subprocess.check_output(
        ["mnexec", "-a", str(a.pid), "ip", "-4", "addr", "show", "dev", iface],
        text=True)
    if target + "/24" not in address:
        raise RuntimeError("Expected isolated lab server interface not found")
    harness = None
    if a.mode == "ml":
        harness = InferenceHarness(load_model(a.weights), load_scaler(a.scaler),
                                   enable_drift=False)
    acc = BinAccumulator(protected_address=target)
    cmd = ["mnexec", "-a", str(a.pid), "tcpdump", "-i", iface,
           "-s", "96", "-B", "4096", "--immediate-mode", "-U",
           "-w", "-", "host", target]
    a.log.parent.mkdir(parents=True, exist_ok=True)
    print(f"Observing {target} on {iface}; mode={a.mode}", flush=True)
    with a.log.open("w", buffering=1) as log:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)
        try:
            for packet in _pcap_records(proc.stdout, target):
                predictions = harness.ingest(packet) if harness else []
                for vec in acc.add(packet):
                    f = dict(zip(LSTM_FEATURES, vec))
                    pps = f["win_in_records"] * 20
                    event = {"timestamp": time.time(), "mode": a.mode,
                             "target": target, "incoming_pps": pps,
                             "outgoing_pps": f["win_out_records"] * 20,
                             "incoming_ip_bps": f["win_in_original_length_sum_bytes"] * 160,
                             "features": f}
                    if not harness:
                        event.update(label="ATTACK" if pps >= a.threshold_pps else "BENIGN",
                                     score=None, threshold_pps=a.threshold_pps)
                    log.write(json.dumps(event) + "\n")
                    if not harness and (pps or event["outgoing_pps"]):
                        print(f"RULE {event['label']} incoming={pps:.0f} pps", flush=True)
                for pred in predictions:
                    event = dict(pred.as_dict(), mode="ml", target=target, event="prediction")
                    log.write(json.dumps(event) + "\n")
                    print(f"ML {pred.label} score={pred.score:.4f}", flush=True)
            if proc.wait() != 0:
                raise RuntimeError("Capture exited unsuccessfully")
        except KeyboardInterrupt:
            pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

if __name__ == "__main__":
    main()
