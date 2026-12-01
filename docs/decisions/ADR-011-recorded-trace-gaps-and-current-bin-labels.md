# ADR-011: Retain observed inactivity; separate current-bin label evidence

Date: 2026-10-27. Status: completed development-view revision; no training.

Preserve the original prototype and conservative sequence index. Its >50 ms
record-gap heuristic was not evidence of capture failure. In a new versioned
view, retain sequences across observed inactivity; block documented missing or
corrupt segments, incompatible boundaries and unresolved ordering. Keep health
UNKNOWN. This reduces censorship of possible pulsed patterns and quiet context.

Label the current bin's protected-group attack activity, not any attack in its
40-bin history. Keep label evidence in an external, hashed manifest. UNKNOWN
health alone does not invalidate a well-supported label; annotations still need
to match the target and packet/group context. No current-bin labels were
approved by this bounded pilot.

The pilot found 1,023 exact-start associations under a locally supported +4h
clock correspondence, 905 consistent tuple/count/end-time sets, six ambiguous
records at shared flow boundaries, six set disagreements and 2,424 noninitial
IPv4 fragments without ports. Some TCP/80 flows have DrDoS_NTP source labels;
these are not automatically packet-level NTP labels. Original timestamps/dates
remain unchanged. Source BENIGN UDP examples include outbound .1 broadcasts,
which do not establish benign ingress workload or whole-bin negatives.

V2 has 1,161 sequences per group (2,322 total), versus original 392 each. Both
protocol groups retain 1,200 UNKNOWN-labelled bins; no split/scaler/training is
created. Require evidence review or additional annotated sessions; unavailable
health logs are not the sole route. See the
[measured report](../lstm-collection-v2-report.md) and
[v2 contract](../../contracts/v1/lstm-recorded-trace-v2.md).
