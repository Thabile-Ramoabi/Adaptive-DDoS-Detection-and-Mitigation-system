# ADR-014: Local SYN flow export does not associate to the available PCAP part

Date: 2026-10-28. Status: accepted for the LSTM reference-label collection.

## Evidence

The complete official flow member `01-12/Syn.csv` (1,582,681 rows; SHA-256
`05a272a7005be14262d3929ad16877db42fc74a03032a3a5b58d0230ab08896a`) was
streamed and CRC-checked. Five deterministic `Syn` rows from `172.16.0.5` to
`192.168.50.1` were selected at 13:30:30, 13:31, 13:32, 13:33, and 13:34.
The complete local PCAP member `SAT-01-12-2018_0` (267,138 records; SHA-256
`f80ca56329edf45129cd924ad0bd09edcac027cb4568177f0b1c113ce31adaf0`) spans all
five source flow windows and was verified against its saved hash/count/CRC.

None of the five flows had a tuple-matching packet, exact-start packet or
observed SYN flag under the zero-offset coordinate. Under +14,400 seconds, the
flows fall beyond the local archive's verified timestamp range. The original
row 1 expects a `.5:53058 -> .1:53058` TCP flow from
13:30:30.741451 to 13:32:26.540760, but this PCAP member contains no packet
matching that tuple/window. The flow source date and official first-day SYN
schedule are scenario context, not a substitute for packet correspondence.

No capture-specific Windows/Ubuntu event logs were present under local `data/`
or `docs/`. Full selected-row evidence is in
`artifacts/metrics/lstm-syn-reconciliation-v2-2026-10-28/syn-association.json`.

## Decision

Do not transfer these source `Syn` annotations to LSTM bins from this PCAP part.
Keep the candidate labels UNKNOWN; this failed association does not establish
BENIGN or prove that no SYN attack occurred. Preserve the v3.2 labels and all
earlier outputs.

The next collection input must be the original PCAP member/part that generated
this SYN flow export, with its capture-to-member mapping and relevant event log.
For row 1, verify the tuple and packet interval above. Do not infer the correct
part from the flow filename, schedule, timestamp, or another mirror.
