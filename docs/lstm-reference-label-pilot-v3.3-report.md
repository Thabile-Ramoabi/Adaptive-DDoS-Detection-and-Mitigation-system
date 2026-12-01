# CIC-DDoS2019 LSTM reference-label review v3.3

> Historical v3.3 sample-only result. The one bounded full selected-interval
> packet/flow census and revised v3.4 labels are documented in the
> [v3.4 report](lstm-reference-label-pilot-v3.4-report.md) and
> [ADR-016](decisions/ADR-016-ntp-mode7-census-label-gate.md). This report and
> the v3.3 artifacts are retained as the earlier review stage; this status
> note was added to point to the later evidence.

Completed 2026-10-28. This selective revision corrects the mode-4-only gate in
the preserved v3.2 policy. The v3.2 labels, files, and decision remain intact;
v3.3 changes only three current-bin labels with bounded, packet-level evidence.
This remains a publisher-reference pilot, not independent ground truth or a
trained detector.

## Evidence axes and policy

Mode 7 is not rejected solely for being different from mode 4. The `ntpdc`
documentation confirms that the utility uses mode 7, while RFC 9327 Appendix A
defines its Remote Facility packet structure. RFC 9327 also says command codes
are implementation-specific. The NTP security notice documents amplification
associated with particular `monlist` request codes; it does not let us infer
that mechanism from mode 7 or from these payloads alone. ([`ntpdc`](https://www.ntp.org/documentation/4.2.8-series/ntpdc/),
[`RFC 9327 Appendix A`](https://www.rfc-editor.org/rfc/rfc9327.html#appendix-A),
[`NTP BUG 1532`](https://www.ntp.org/support/securitynotice/ntpbug1532/))

| Evidence axis | v3.3 treatment |
| --- | --- |
| Publisher binary annotation | `DrDoS_NTP` is preserved as the CIC flow publisher's ATTACK annotation. It is not independent truth and does not verify the attack subtype. |
| Packet/flow association | A witness needs an exact tuple, inbound direction to `192.168.50.1`, and the saved `CONCORDANT` flow-set result. The association remains conditional on the explicitly scoped +14,400-second flow/capture coordinate. |
| Protocol/mechanism | A plausible standard NTP mode-4 packet or a structurally consistent, successful mode-7 response can support a publisher-reference witness when the other axes also pass. Mode alone never labels a bin. |
| Capture health | Still UNKNOWN. CRC and flow-set agreement do not establish complete packet observation. |

For a mode-7 attack witness, v3.3 requires response bit `R=1`, error `Err=0`,
zero reserved `MBZ` bits, supported field ranges, and payload length consistent
with `Count × Size`. A mode-7 request, an error response, a truncated or
authenticated message whose trailer length cannot be resolved, or an invalid
header remains insufficient for this reflection-response reference rule. A
valid request is not itself proof of an attack. Port 123 is recorded as
corroboration, not made a mandatory format test. Implementation and request
code meaning remain separate fields.

## Bounded payload review

The saved deterministic samples identified exact member ordinals and
flow-set-concordant source rows, but had retained only the first-octet mode
interpretation. I read the three necessary complete ZIP members to recover the
sample bytes and rechecked their prior hashes and ZIP CRCs: `_0` (267,138
records), `_07` (403,352), and `_013` (403,224). That is 1,073,714 records in
three members, not a new full archive census. The 14 saved attack-candidate
examples and seven saved source-BENIGN UDP comparison examples were inspected.

The positive minute examples all passed the complete RFC 9327 mode-7 format
checks. The common header is `d7 ?? 03 2a 00 06 00 48`: response `R=1`, more
`M=1`, version 2, mode 7, unauthenticated, implementation 3, request code 42,
no error, count 6, `MBZ=0`, item size 72, and 432 data bytes (`6 × 72`). The
declared UDP payload is 440 bytes: the 8-byte mode-7 header plus those 432 data
bytes. IP and UDP lengths agree; each sampled record is 482 bytes captured and
482 bytes original.

| Current bin | Capture record / source flow row | Header | UDP ports | Result |
| ---: | --- | --- | --- | --- |
| 716, early | `_0` ordinal 237197 / row 15458 | `d700032a00060048`, sequence 0 | 634 → 44406 | Plausible mode-7 response; flow set concordant |
| 953, middle | `_07` ordinal 1376 / row 49303 | `d704032a00060048`, sequence 4 | 660 → 29032 | Plausible mode-7 response; flow set concordant |
| 1199, late | `_013` ordinal 176193 / row 85631 | `d711032a00060048`, sequence 17 | 634 → 6684 | Plausible mode-7 response; flow set concordant |

All 12 minute attack-candidate samples (four each in these three bins) have
that consistent response shape, with changing sequence numbers and otherwise
the same implementation/request/count/size fields. `M=1` marks each as a
non-final response fragment; the complete multi-packet exchanges and sequence
continuity were not established. All sampled source flow rows carry the
publisher annotation `DrDoS_NTP`, match the observed tuples, and have saved
`CONCORDANT` flow-set evidence. This supports **three publisher-derived binary
ATTACK reference bins**, conditional on the scoped time correspondence. It
does not prove independent malicious intent or verify a `monlist` attack.

Every positive sample uses nonstandard ports: sampled source ports are 634,
640, 657, or 660, and the sampled destination ports are ephemeral; port 123 is
absent. The request operation is implementation-specific (`implementation=3`,
`request_code=42`) and no matching pinned daemon source/version is available,
so its meaning is unresolved. These victim-side packets do not provide the
request-side bytes needed to calculate an amplification factor.

The early former positive at bin 680 is a counterexample to using the low three
bits as an NTP test. Its first octet is `0x4f` (`OPTIONS `), which happens to
have mode bits 7. The UDP record is 460 bytes, source `.5:65509` to
`.1:5060`, and the source flow row 256 is `DrDoS_NTP` with a concordant flow
set. But the alleged mode-7 header has nonzero reserved bits (`MBZ=5`), count
3918, item size 800, and 410 un-authenticated data bytes, which cannot satisfy
the format or `Count × Size` length rule. Both saved records in this bin fail
the same checks. The association and publisher annotation remain evidence;
the bin stays UNKNOWN and is not reclassified BENIGN. The exact application
protocol behind the `OPTIONS ` prefix is not asserted.

Seven sampled source-BENIGN UDP records provide negative comparisons. They
include outbound broadcast traffic on ports 8612/8610 and mDNS on port 5353;
their payloads do not pass the mode-7 response test. The early `OPTIONS `
counterexample is the stronger mode-bit false positive. Traffic volume,
filename, and model output were not used to choose or label examples.

The mode-7 rule does not change the existing TCP/80 exclusion. The scoped flow
export contains 81 `DrDoS_NTP` TCP/80 flows and the capture census includes 550
corresponding records, with HTTP GET and response examples plus ordinary TCP
control packets. Those annotations remain excluded from NTP transfer and
UNKNOWN; they are not converted to BENIGN. See the preserved warning in
[v3.2 report](lstm-reference-label-pilot-v3-report.md) and [ADR-013](decisions/ADR-013-ntp-label-semantics-review.md).

## v3.3 labels and sequence targets

Only bins with a saved, inspected witness were promoted. Of the 476 v3.2
candidate ATTACK bins, three minute bins are now ATTACK references, one early
bin has contradictory packet-format evidence and remains UNKNOWN, and the
other 472 remain UNKNOWN without a full per-bin payload review.

| Interval / group | BENIGN bins | ATTACK bins | UNKNOWN bins | Eligible known sequence targets |
| --- | ---: | ---: | ---: | ---: |
| Early 90 s / TCP `.1` | 0 | 0 | 1,800 | 0 |
| Early 90 s / UDP `.1` | 5 | 0 | 1,795 | 5 |
| Prototype minute / TCP `.1` | 5 | 0 | 1,195 | 5 |
| Prototype minute / UDP `.1` | 0 | 3 | 1,197 | 3 |
| **Total** | **10** | **3** | **5,987** | **13** |

The index still has 5,844 overlapping sequences; 13 have a known current-bin
reference target. There are no final train/validation/test splits and no model
training. The five source-BENIGN UDP bins remain outbound; there is no
confirmed BENIGN ingress UDP bin. Prior RF/XGBoost exposure and same-session
correlation remain limitations.

The v3.3 artifacts are separate at
`artifacts/metrics/lstm-evidence-label-pilot-v3.3-2026-10-28/`:

- `labels.jsonl` and `sequence-index.jsonl` contain the three selective label
  updates. Each promoted bin records one packet witness; remaining bin records
  stay counted as not packet-reviewed.
- `features.jsonl` is byte-identical to v3.2. The association census is copied
  unchanged.
- `ntp-mode7-review.json` contains the parsed headers, source rows, tuples,
  ports, member hashes, sample decisions, and unresolved semantics.
- `report.json` records 3 ATTACK, 10 BENIGN, 5,987 UNKNOWN bins, and 13 eligible
  known sequence targets.

The v3.2 SYN finding is preserved; no SYN scan was repeated. Under the +4-hour
hypothesis, its expected traffic lies beyond this archive's verified time
range. That is only a hypothesis for locating the corresponding source part,
not a verified capture mapping; see [ADR-014](decisions/ADR-014-syn-flow-pcap-partition-mismatch.md).

## Collection decision

A larger labelled export is **not yet justified for supervised LSTM training**.
Three positive bins and ten source-BENIGN bins are too small and context-skewed;
472 candidate bins remain unreviewed, no BENIGN ingress UDP bin is supported,
the clock/day/target correspondence is unresolved, and the labels are not
independent ground truth. The v3.3 records are useful as a small
publisher-reference development pilot only.

Do not acquire another mirror of the same archive now. The smallest useful
next evidence is:

1. For expanding this source's attack labels, one bounded per-record mode-7
   format census over the already selected intervals, followed by promotion
   only of bins with a packet witness and concordant flow association. This
   can reduce UNKNOWN coverage but cannot resolve independent truth or the
   source's capture-day/target ambiguity.
2. For a stronger collection, obtain a capture-to-flow/member mapping (or
   equivalent packet/flow correspondence) for the publisher's NTP rows and a
   known benign **inbound UDP** session to the protected group. For mode-7
   subtype attribution, also obtain the matching daemon implementation/version
   for implementation 3/request 42. A short isolated paired request/response
   capture under that pinned implementation can establish code semantics; it
   cannot by itself establish attack intent. Event logs are useful but are not
   the only route to packet/flow evidence.

## Reproduction and checks

Bounded selective review and v3.3 output:

```powershell
python.exe -u ml/data/revise_lstm_label_pilot_v33.py --source-dir artifacts/metrics/lstm-evidence-label-pilot-v3.2-2026-10-28 --pcap-archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --output-dir artifacts/metrics/lstm-evidence-label-pilot-v3.3-2026-10-28 --max-output-bytes 33554432
```

The three member hashes matched the prior verified inventory and all three ZIP
CRCs passed. Runtime was 6.83 seconds; output size was 11,313,598 bytes. The
original ZIP and v3.2 artifacts were not modified.

Focused tests cover mode-7 field and length validation, mode-bit false
positives, request/error responses, truncation/fragments, mode-4 compatibility,
the publisher-flow evidence gate, and selective bin promotion. Full test and
lint results are recorded after this report is finalized.
