# Reference-derived current-bin labels v3.2

> Historical contract for the immutable v3.2 label output. The mode-4-only
> future ATTACK gate is superseded for new evidence by
> [v3.3](lstm-reference-labels-v3.3.md); v3.2 labels are not rewritten.

This version corrects the protocol test used for the v3.1 CIC-DDoS2019 pilot.
The 30 numeric v2 window features and their order are unchanged. These labels
are publisher-reference labels, not independently verified ground truth.

## Target and separation

For configured group `192.168.50.1`, label attack activity during the current
half-open 50 ms bin. A 40-bin sequence ends at its current target bin; earlier
attack activity in the history does not propagate the label forward. Predictor
features contain only observed numeric features. Source CSV labels, packet
addresses, flow IDs, evidence, confidence, and ground-truth fields stay in
separate metadata files.

Raw capture timestamps are unchanged. The explicit +14,400 second correspondence
is limited to the two audited intervals and the matching NTP flow export. It is
not a general timezone/date correction.

## Annotation meaning and packet compatibility

The official dataset description says CICFlowMeter CSVs contain labelled flows
associated using timestamp, source/destination addresses and ports, and
protocol; it also describes separately generated background traffic. The
historical labeling implementation and capture-specific event logs were not
provided. `BENIGN` and `DrDoS_NTP` are therefore source annotations, not packet
ground truth.

NTP annotations on TCP/80 are excluded from NTP attack transfer. In the scoped
capture, such flows include HTTP GET/response payloads and ordinary TCP control
traffic. These records remain UNKNOWN; they are not relabelled BENIGN.

For this pilot, mode 7 does **not** verify an NTP packet. RFC 1305 reserves mode
7 for private use and permits arbitrary packet content after the first octet.
No capture-specific private-mode format is available. A future positive NTP
association requires a plausible NTP header with standard server mode 4, an
inbound UDP record to the protected destination, a `DrDoS_NTP` source annotation,
and a concordant complete flow set. Nonstandard ports are retained and flagged;
port 123 is corroborating evidence, not a filename-derived substitute for
packet semantics. This still produces a reference-derived label, not
independent proof of malicious intent.

## Current-bin aggregation

- **ATTACK:** at least one sufficiently supported reference attack association
  exists in the current bin. Unmatched records remain counted but do not erase
  that positive witness.
- **BENIGN:** the bin is nonempty and every observed group record has a
  concordant source-BENIGN association, with no conflicting annotations or
  relevant unresolved records.
- **UNKNOWN:** empty bins, ambiguity, incomplete accounting, conflicting labels,
  incompatible packet behavior, or an attack annotation whose packet semantics
  are not verified.

Ambiguity is local. If candidate binary labels disagree, that record is
UNKNOWN. If they agree, preserve membership ambiguity and apply the documented
association rule. Flow bounds alone do not prove packet membership. Do not
promote an empty bin to BENIGN or infer labels from the scheduled scenario,
traffic volume, model outputs, or previous bins.

## Coverage and partitioning

Collection health and observation coverage remain UNKNOWN independently of the
label. A reference label does not establish that no packets were lost. Preserve
observed inactivity and all duplicate-looking or retransmission-like records.
Do not call unobserved intervals benign.

Full 40-bin sliding histories overlap and are correlated examples, not
independent sessions. Reserve complete capture/session groups before assigning
future train/validation/test partitions. The pilot has no final split and no
training run.
