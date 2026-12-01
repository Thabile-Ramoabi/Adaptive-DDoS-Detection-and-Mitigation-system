# CIC-DDoS2019 LSTM reference-label review v3.4

Completed 2026-10-28. This version applies the mode-7 evidence review to the
already selected early 90-second candidate and prototype-minute intervals.
It preserves v3.2 and v3.3 labels and artifacts. These remain publisher-derived
reference labels, not independent ground truth, and no LSTM was trained.

## Decision and evidence axes

Mode 7 is not rejected solely because it is not mode 4, and a mode number by
itself is not attack evidence. The label decision keeps four separate facts:

| Evidence axis | v3.4 treatment |
| --- | --- |
| Publisher binary annotation | `DrDoS_NTP` remains the CIC flow publisher's ATTACK annotation. It does not establish independent truth or an attack subtype. |
| Packet/flow association | A positive packet must match a `DrDoS_NTP` source flow by transport tuple and the explicitly scoped +14,400-second coordinate. The candidate flow must also pass complete observed packet-count, direction-count, first-time and last-time checks across the scanned members. |
| Protocol/mechanism | At least one inbound current-bin packet must pass a full mode-4 shape or RFC 9327 mode-7 successful-response shape. Mode alone, traffic volume, file name, and model output are not used as evidence. |
| Capture health | Still UNKNOWN. Member hashes, ZIP CRC, and flow-set concordance do not establish complete packet capture. |

The +4-hour coordinate is used only for these two saved intervals. It is not a
timezone correction or universal date mapping. Source-flow annotations remain
conditional on that mapping.

For mode 7, the bounded parser checks the whole 8-byte header: response and
more bits, version, mode, authentication and sequence bits, implementation,
request code, error, count, reserved `MBZ`, and item size. It checks IP/UDP
length agreement and the RFC 9327 payload constraints: version 1–4, supported
error codes, `MBZ=0`, count and item size no greater than 500, request data of
exactly 40 bytes, response data no larger than 500 bytes, and sufficient
payload for `Count × Size`. Authenticated messages remain unresolved because
the implementation-specific trailer length is not guessed. A successful
response witness requires `R=1` and `Err=0`; requests and error responses do
not meet that rule. See [RFC 9327 Appendix A](https://www.rfc-editor.org/rfc/rfc9327.html#appendix-A),
the [`ntpdc` mode-7 documentation](https://www.ntp.org/documentation/4.2.8-series/ntpdc/),
and [NTP BUG 1532](https://www.ntp.org/support/securitynotice/ntpbug1532/).

## Bounded census and findings

Saved representative samples were retained and reviewed first. The early
bin 680 counterexample is a 460-byte UDP `OPTIONS `-like payload whose first
octet happens to have low mode bits 7. Its purported mode-7 header has
`MBZ=5`, count 3918, item size 800, and only 410 bytes after the header, so it
fails the documented structure and length checks. Both observed records fail.
This contradicts interpreting those two payloads as valid mode-7 messages;
it does not establish what application protocol they are, and does not make
the bin BENIGN.

Because the saved samples could not decide the other candidate bins, one
bounded census read the complete 14 previously selected PCAP members and the
already audited NTP flow CSV member. It did not read the rest of the PCAP ZIP,
extract the archives, download data, or modify `data/raw/`.

- PCAP records scanned: **5,508,153** across 14 members. All member hashes
  matched the prior inventory; ZIP CRC checks passed; no within-member or
  cross-member timestamp reversal was found.
- NTP flow rows scanned: **1,217,007**. The prior flow-archive SHA recorded in
  the v3.2 manifest matches the existing audit metadata; the selected member's
  SHA256 was recomputed while streaming and its ZIP CRC passed. The full
  2.3 GB flow archive was not rehashed in this pass.
- Of **476** source candidate ATTACK bins, **475** had at least one compatible
  inbound packet directly matched by tuple and scoped time to a `DrDoS_NTP`
  flow whose full observed flow set was concordant. The remaining bin, early
  bin 680, stays UNKNOWN. These labels were promoted only after the packet and
  flow evidence checks; they were not restored from the source labels alone.
- The complete packet parser recorded **5,052,694** successful mode-7 response
  records (`R=1`, `Err=0`) in the candidate bins, all on nonstandard UDP ports
  with no port 123. It also recorded 384 mode-7 error responses, 35 invalid
  mode-7-like candidate payloads, and four other UDP payloads. An invalid
  low-bit candidate is not by itself proof of another protocol. The sampled
  valid responses use ports such as 634, 640, 657, and 660 to ephemeral
  destinations.
- The flow scan contained 70,256 candidate rows: 70,224 flow sets were
  concordant, four disagreed, and 28 had no observed packets in the scanned
  members. Direct packet-flow association counts can count one packet more
  than once when same-binary source-flow membership is ambiguous; the census
  records those candidate memberships separately.

The tuple/time flow candidates in the UDP protected group were:

| Interval / direction | Candidate association counts |
| --- | --- |
| Early 90 s / inbound | 2 attack-binary candidates |
| Early 90 s / outbound | 30 BENIGN candidates |
| Prototype minute / inbound | 5,053,108 attack-binary candidates; 4 BENIGN candidates; 2 same-binary membership-ambiguous records; 1 unmatched record |
| Prototype minute / outbound | 4 BENIGN candidates |

These are source-flow tuple/time matches before the final per-flow
concordance gate. The census found 5,052,609 direct packet-to-flow witness
associations in the ATTACK candidate bins; that association count may include
the same packet more than once under ambiguous same-binary flow membership.
The separate 4 BENIGN inbound candidates do not cancel other packet-level
ATTACK witnesses in a current-bin activity target.

The inspected early, middle, and late positive samples had headers
`d700032a00060048`, `d704032a00060048`, and `d711032a00060048`: version 2,
mode 7, response and more bits set, unauthenticated, implementation 3,
request 42, error 0, count 6, `MBZ=0`, item size 72, with 432 data bytes
matching `6 × 72`. Each sampled response fragment had a concordant source-flow
row. The request-code meaning and implementation version remain unknown;
the `M=1` samples are non-final fragments and sequence continuity was not
established. These records support a plausible mode-7 interpretation, but do
not identify `monlist`, establish malicious intent independently, or permit
an amplification factor to be inferred from victim-side traffic alone.

## Labels and sequence targets

The 10 existing BENIGN bins remain unchanged. The 5,844 sequence index rows
also remain unchanged in features and boundaries; only their current-bin
target fields are revised. Sliding sequences overlap and are correlated.
There are no train/validation/test assignments.

| Interval / group | BENIGN bins | ATTACK bins | UNKNOWN bins | Eligible known current-bin sequence targets |
| --- | ---: | ---: | ---: | ---: |
| Early 90 s / TCP `.1` | 0 | 0 | 1,800 | 0 |
| Early 90 s / UDP `.1` | 5 | 0 | 1,795 | 5 |
| Prototype minute / TCP `.1` | 5 | 0 | 1,195 | 5 |
| Prototype minute / UDP `.1` | 0 | 475 | 725 | 475 |
| **Total** | **10** | **475** | **5,515** | **485** |

The early source-BENIGN UDP bins are outbound; there is still no confirmed
BENIGN ingress UDP bin. The minute's 475 ATTACK bins are publisher-reference
labels in one capture context. They are not 475 independent sessions, and
they are exposed to the same CIC-DDoS2019 source family as prior RF/XGBoost
experiments.

The TCP/80 warning remains in force: 81 source flows annotated `DrDoS_NTP`
use TCP/80, with 550 associated capture records in the earlier census and
HTTP/control behavior in the saved samples. They remain excluded from NTP
attack transfer and UNKNOWN; no warning was removed or converted to BENIGN.
See the preserved [ADR-013](decisions/ADR-013-ntp-label-semantics-review.md).

The SYN finding is also preserved. No SYN scan was repeated. The +4-hour
hypothesis places the expected records beyond this archive's verified range;
that remains a search hypothesis, not a verified capture mapping. See
[ADR-014](decisions/ADR-014-syn-flow-pcap-partition-mismatch.md).

## Artifacts and collection decision

The separate v3.4 output is
`artifacts/metrics/lstm-evidence-label-pilot-v3.4-2026-10-28/`. It contains
the revised labels and sequence targets, unchanged features and prior
association census, `ntp-mode7-census.json`, `report.json`, and a label
manifest. Total output size is **27,382,748 bytes**, below the 32 MiB limit.
The v3.2 source hashes and feature/association-census hashes match the
preserved inputs.

A larger **same-session publisher-reference export is justified** to study
onset, bursts, and recovery around this verified mode-7 context. It is not
yet a sufficient supervised training or independent evaluation collection.
The most important missing context is benign inbound UDP to the protected
service, plus another capture session before making any independence claim.
The smallest next collection is a bounded capture of known benign UDP ingress
to `.1` with the service, direction, capture clock, and packet/flow mapping
recorded; expand adjacent intervals from the current archive separately to
cover onset and recovery. Keep labels UNKNOWN wherever packet-flow evidence
does not meet the same gate. A pinned daemon implementation/source for
implementation 3/request 42 would clarify subtype semantics, but event logs
are not the only way to establish binary reference labels.

## Reproduction and checks

One bounded census and the focused checks were run with:

```powershell
python.exe -u ml/data/census_lstm_ntp_mode7_v34.py --source-dir artifacts/metrics/lstm-evidence-label-pilot-v3.2-2026-10-28 --pcap-archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --flow-archive data/raw/cic-ddos-2019-official/CSV-01-12.zip --flow-member-audit artifacts/metrics/official-ntp-audit-2026-10-09/member-audit.json --output-dir artifacts/metrics/lstm-evidence-label-pilot-v3.4-2026-10-28 --max-output-bytes 33554432
python.exe -m pytest tests/ml tests/contract -q -p no:cacheprovider --basetemp artifacts/metrics/lstm-ntp-mode7-final-tests-2026-10-28
python.exe -m ruff check ml/data/census_lstm_ntp_mode7_v34.py ml/data/ntp_protocol_evidence.py ml/data/revise_lstm_label_pilot_v33.py tests/ml/test_lstm_ntp_mode7_census_v34.py tests/ml/test_ntp_protocol_evidence.py tests/ml/test_lstm_label_pilot_v33.py
python.exe -m ruff format --check ml/data/census_lstm_ntp_mode7_v34.py ml/data/ntp_protocol_evidence.py ml/data/revise_lstm_label_pilot_v33.py tests/ml/test_lstm_ntp_mode7_census_v34.py tests/ml/test_ntp_protocol_evidence.py tests/ml/test_lstm_label_pilot_v33.py
```

The census completed in 298.15 seconds. The full ML and contract suite passed:
**74 passed in 16.51 seconds**. Ruff reported all six changed Python files
clean, and all six were already formatted. `py_compile` also passed for the
changed implementation and tests.
