# LSTM reference expansion and controlled-session plan v3.5

> **Commissioning update (2026-10-28):** The smoke invocation examples in this
> historical plan predate the required evidence-backed `--runtime-map`.
> Collection is currently blocked because the accessible WSL environment is
> not the lab. Use the [smoke commissioning report](lstm-smoke-commissioning-report-v1.md)
> for the current preflight, runtime-map requirements and exact command. No
> smoke capture or paired session has been started.

Completed 2026-10-28. This moves from the NTP protocol review to collection
preparation. The frozen v3.4 labels, all prior LSTM outputs, and the RF and
XGBoost artifacts were preserved. No detector was trained; no live traffic,
network replay, namespace setup, route change, router change or mitigation was
run.

## Protocol-review milestone closed

The accepted binary label is a **CIC publisher-derived reference annotation**
for NTP attack activity directed to the protected group during the current
50 ms bin. It is not independently verified ground truth.

The v3.4 gate requires a current-bin inbound packet with a complete supported
NTP mode-4 shape or successful RFC 9327 mode-7 response shape, direct tuple and
scoped-time association to an attack-annotated source flow, no conflicting
binary flow candidate for the witness packet, and a concordant complete
observed flow set. Mode alone, volume, filename and model output are not
evidence. This supports 475 of 476 candidate bins; the malformed early
counterexample remains UNKNOWN. A plausible mode-7 interpretation does not
identify request-code meaning, `monlist`, intent or amplification. Request-code
subtype clarification is optional follow-up and is not a blocker for this
binary reference collection.

The +14,400-second coordinate remains scoped to the previously reviewed
intervals. The expansion below makes **no clock-map extension** and applies no
timestamp shift. The TCP/80 `DrDoS_NTP` contamination warning remains active.
The failed SYN reconciliation finding is unchanged; it was not repeated.
Details remain in [v3.4](lstm-reference-label-pilot-v3.4-report.md) and
[ADR-016](decisions/ADR-016-ntp-mode7-census-label-gate.md).

## One bounded reference expansion

The selected interval is `[2018-12-01T14:34:30Z,
2018-12-01T14:38:30Z)`: 90 seconds before and 90 seconds after the reviewed
minute. It uses the existing `protected-50-1-tcp-any` and
`protected-50-1-udp-any` groups, 50 ms bins and 40-bin histories. Packet
timestamps remain encoded UTC and unchanged.

The established exporter streamed 59 selected ZIP members to EOF and verified
their saved hashes and ZIP CRCs. No timestamp reversals, cross-member overlaps
or documented capture-break intervals occurred. The stream contained 23.68
million capture records, including 23,143,065 in the requested interval and
23,136,028 assigned to the protected TCP/UDP groups. It recorded 117 gaps over
the 250 ms conservative gap threshold. Those are **observed record
inactivity**, not proof of capture failure. Retransmissions and duplicate-
looking records were retained.

The expanded bins were compared to v3.4 by exact group and start timestamp.
All 2,400 central-minute feature rows match v3.4 feature values and masks; the
30-feature order is unchanged. The complete v3.4 label and per-bin evidence
fields were copied only on exact matching rows. No labels were inferred from
the flanks or from silence. The general feature scan re-read packet records,
but no NTP mode-7 census or flow-file reconciliation was run.

| Group | ATTACK reference bins | BENIGN reference bins | UNKNOWN bins | Known current-bin sequence targets | Attack episodes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Protected `.1`, TCP | 0 | 5 | 4,795 | 5 | 0 |
| Protected `.1`, UDP | 475 | 0 | 4,325 | 475 | 3 |
| **Total** | **475** | **5** | **9,120** | **480** | **3** |

The 3,600 flanking bins per group remain UNKNOWN. The other 1,920 central-minute
bins remain UNKNOWN under the original v3.4 evidence rules. The five BENIGN
bins are TCP; there is still no confirmed benign ingress UDP. The 475 ATTACK
bins lie in three contiguous bursts, not 475 independent examples. Five
non-adjacent BENIGN bins count as five separate short episodes.

The original conservative gap-blocked exporter emitted 2,642 sequences per
group. The v3.5 recorded-trace index retains histories across observed
inactivity because no documented break, incompatible boundary or ordering
issue was found. It contains **4,761 sequences per group (9,522 total)**; 480
have known current-bin reference targets and 9,042 have UNKNOWN targets.
Collection health and observation coverage remain UNKNOWN. The sequences
overlap and are correlated; this is not 9,522 independent samples and no data
split is assigned.

The separate artifacts are under
`artifacts/metrics/lstm-reference-expansion-v35-2026-10-28/` and
`artifacts/metrics/lstm-reference-expansion-labelled-v3.5-2026-10-28/`.
The feature, label and sequence-index files in the labelled output total
18,385,204 bytes; all files including report and manifest remain under the
20 MiB output limit (18,390,279 bytes total). The bounded scan ran for
**456.65 seconds**. Available physical memory
was 4.62 GB before and 4.49 GB after, of 16.87 GB total; process working set
peaked at 63.7 MB. C: had 80.72 GB free after the scan. These are measured
offline resource readings, not throughput claims.

## Controlled collection configuration

`config/lstm-controlled-sessions-v1.json` reserves six paired sessions before
collection: two each for train, validation and test. Every such session
contains both benign and attack scenarios, so the model is not asked to learn
from a CIC-only attack label paired with lab-only benign labels. A separate
`lab-smoke-benign-01` run is reserved as smoke-only and excluded from every
partition.

Each session is 240 seconds, capped at 512 MiB of classic Ethernet PCAP. It
uses the same protected-side Tier 2 capture point, exact TCP/UDP grouping and
feature order, 50 ms bins and 40-bin histories. The schedule contains a quiet
lead-in; benign TCP and UDP ingress; four legitimate TCP bursts; sustained
benign TCP and UDP loads; 10-second SYN and UDP attack phases mixed with
legitimate traffic; cessation, recovery and post-recovery context. Rates and
seeds vary by reserved session. The benign UDP and UDP attack generators send
the same 48-byte NTPv4 client request to UDP/123 at low and bounded higher
rates, so UDP/NTP identity alone cannot separate those scenarios.
The UDP attack is a direct high-rate request load; it is not a
reflection/amplification experiment.

Action schedules, generator namespace/tool identity, service/protocol, UTC
start/stop acknowledgements and capture clock are recorded separately from
packet evidence. A scheduled attack without matching target-inbound records
cannot become ATTACK. An empty bin remains UNKNOWN. Bins spanning uncertain
action transitions remain UNKNOWN. Lab scenario evidence remains a different
source from CIC publisher references.

The repo currently contains a Mininet topology scaffold and six router
namespace names, but no runnable nine-namespace scenario script. The endpoint
namespace names in the new config are explicit unverified role placeholders;
the protected-side Ethernet interface is also unknown. The collector's
preflight requires those existing namespaces, routes and services to already
exist, and refuses to run without an explicit interface. It creates no
namespace, route, service or router configuration. The host must provide:

- `border-a` with the same protected-side Ethernet interface for every run;
- existing `benign-client`, `attack-client` and `protected-server` namespaces
  or an operator-supplied mapping to existing namespace names;
- `192.168.50.1` in the protected server namespace, `iperf3` on TCP/UDP 5201,
  NTP on UDP/123, and pre-existing routes through the same border;
- an isolated Linux host with `ip`, `dumpcap`, `iperf3`, `nping`, `ss`, Python
  and at least 1.25 GiB free before each run.

The capture config reserves whole session IDs before collection:

| Partition | Reserved sessions |
| --- | --- |
| Training | `lab-train-01`, `lab-train-02` |
| Validation | `lab-validation-01`, `lab-validation-02` |
| Test | `lab-test-01`, `lab-test-02` |
| Smoke-only | `lab-smoke-benign-01` |

No source session or overlapping sequence may cross these partitions. The
inspected CIC recording stays development/reference material. The planned
session count may still prove too small once actual target-observed labelled
coverage is measured.

### Commands

On the existing isolated Linux lab, first inspect its current state without
changing it:

```bash
sudo ip netns list
sudo ip -n border-a -o link show
sudo ip -n protected-server -o -4 addr show
sudo ip netns exec protected-server ss -H -lnt
sudo ip netns exec protected-server ss -H -lun
```

Review the benign smoke plan; this command starts no traffic:

```bash
python3 ml/data/collect_lstm_namespace_session.py --session lab-smoke-benign-01
```

After the existing topology owner confirms the endpoint mappings, routes,
listeners and capture interface (represented below by the shell variable), run
the bounded benign smoke session:

```bash
CAPTURE_IF='<verified protected-side Ethernet interface in border-a>'
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-smoke-benign-01 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
```

Review the manifest and capture before starting paired sessions. Run each
reserved session as its own command so packet evidence and failures can be
reviewed before proceeding:

```bash
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-train-01 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-train-02 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-validation-01 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-validation-02 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-test-01 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
sudo python3 ml/data/collect_lstm_namespace_session.py --session lab-test-02 --capture-interface "$CAPTURE_IF" --output-root artifacts/lstm-lab-collection-v1 --execute --ack-isolated-lab
```

Each successful session manifest stores exact post-capture commands to run the
existing bounded PCAP inventory and feature exporter using the recorded grid
times. Scenario labels still need an offline reconciler that confirms target
packet observations and preserves ambiguous bins as UNKNOWN.

## Training gate and next action

Start LSTM training only after the smoke run proves the configured capture
point sees both directions and the benign TCP/NTP traffic, and after the six
paired sessions have been collected and packet-reconciled. For each TCP and
UDP group, every reserved train, validation and test partition must contain
target-observed BENIGN and ATTACK examples; benign UDP/NTP and higher-rate
UDP/NTP must both be represented. Require at least 200 approved current-bin
targets per class/group in training and at least 50 per class/group in each
validation/test partition, spanning both reserved sessions in that
partition. Keep transition bins and unsupported/ambiguous observations
UNKNOWN, check that no sequences cross sessions, and report session and burst
counts separately from overlapping sequence rows. If these gates fail,
collect additional paired sessions before training.

The next concrete action is for the existing namespace lab owner to provide
the live namespace-role mapping and protected-side `border-a` Ethernet
interface, then run the smoke-only command. Do not start the paired attack
sessions until its captured packets and capture integrity have been reviewed.

## Reproduction and checks

Expansion feature export:

```powershell
python.exe -u ml/data/build_lstm_bins.py --archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --audit-dir artifacts/metrics/pcap-audit-2026-10-27 --groups config/lstm-prototype-groups.json --start 2018-12-01T14:34:30Z --end 2018-12-01T14:38:30Z --bin-ms 50 --sequence-bins 40 --gap-threshold-ms 250 --max-groups 8 --oversize-bytes 65535 --output-dir artifacts/metrics/lstm-reference-expansion-v35-2026-10-28 --max-output-bytes 33554432
python.exe -u ml/data/attach_lstm_v34_expansion.py --export-dir artifacts/metrics/lstm-reference-expansion-v35-2026-10-28 --v34-dir artifacts/metrics/lstm-evidence-label-pilot-v3.4-2026-10-28 --capture-breaks artifacts/metrics/lstm-collection-inputs-v2-2026-10-27/capture-breaks.json --output-dir artifacts/metrics/lstm-reference-expansion-labelled-v3.5-2026-10-28 --max-output-bytes 20971520
```

The benign smoke plan was run in read-only plan mode and reported
`traffic_started: false`. No namespace or capture preflight was run because the
required Linux lab mappings are absent here. Tests and lint:

```powershell
$env:PYTHONPATH = 'ml'
python.exe -m pytest tests/ml tests/contract -q -p no:cacheprovider
python.exe -m ruff check ml/data/attach_lstm_v34_expansion.py ml/data/collect_lstm_namespace_session.py ml/data/lstm_udp_ntp_sender.py tests/ml/test_lstm_collection_v35.py
python.exe -m ruff format --check ml/data/attach_lstm_v34_expansion.py ml/data/collect_lstm_namespace_session.py ml/data/lstm_udp_ntp_sender.py tests/ml/test_lstm_collection_v35.py
python.exe -m py_compile ml/data/attach_lstm_v34_expansion.py ml/data/collect_lstm_namespace_session.py ml/data/lstm_udp_ntp_sender.py
```

The ML and contract suite passed **80 tests**. Ruff check, format check and
`py_compile` passed. The repository `.gitignore` excludes `artifacts/**`; this
workspace mount did not include a `.git` directory, so Git status could not be
checked.

The PCAP archive was read only. The existing raw CSV, PCAP archive, v3.4 label
output, previous prototypes, RF/XGBoost models and thresholds were not
modified.
