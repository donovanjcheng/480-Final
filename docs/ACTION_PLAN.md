# Did the maintenance change reach the right controllers?
## Execution plan · CS 480 Track B · November 30–December 11, 2026

**Build an offline verifier for hospital facilities maintenance.** Given one work order, an asset-to-register map, and a Modbus/TCP capture, produce a closeout report showing which listed controllers have corroborating evidence, which require follow-up, and which other mapped controllers received writes outside the listed scope. Every affirmative finding must point to packet frames a reviewer can open. The tool is the deliverable; the simulator supplies evidence for evaluating it.

### 1. Define success before coding

Use three simulated air-handling controllers (AHU-A, B, C). Work order WO-17 lists A and B for a telemetry reporting-interval change from 60 to 30 seconds. C is mapped but not listed. In the main demo:

| Asset | Capture evidence | Required report finding |
|---|---|---|
| A | Read 60; write 30 acknowledged; independent client reads 30 | Listed change corroborated |
| B | Write 30 acknowledged; no subsequent read covering this offset | Listed write acknowledged; outcome unresolved |
| C | Read 60; write 30 acknowledged; later read 30 | Change corroborated outside listed scope |

Also require a separate case where B has **no observed write**. B must still appear because the work order, not the traffic, defines the expected asset list. “Not observed” must never become “did not happen.” A non-listed asset is not proof of misconduct. A changed register is not proof that a physical device acted or that its new value persisted.

**Boundaries:** one order per capture; one monitored 16-bit unsigned holding register per asset; ordinary unencrypted Modbus/TCP; function 03 reads, function 06 writes, and their exceptions. Run the testbed on loopback or an authorized isolated VM. Give the simulated register a documented meaning; do not claim hospitals generally use that offset, protocol, or workflow. No real building, medical device, hospital data, vendor service, or PLC hardware is required.

### 2. Prepare the environment

| Resource | Purpose and readiness check |
|---|---|
| Linux workstation or VM | One host is enough. Use the same clock for captures and order generation. Reserve a durable project directory or Git repository; `/tmp` may be cleared. |
| Python, virtual environment, Git | Implement the verifier with the standard library (`argparse`, `csv`, `subprocess`, a structured TShark output parser). Record Python and dependency versions; commit a small known-answer fixture or document how to obtain it. |
| TShark, Wireshark, dumpcap | TShark decodes saved captures; Wireshark provides manual frame inspection; dumpcap collects only the local test traffic. Python 3.14.10, TShark 4.7.4, dumpcap and editcap were found on the planning host. Live capture permission has **not** been confirmed. |
| PyModbus or equivalent local simulator | Provides three servers, an ordinary maintenance client, and a separate reader. PyModbus was **not installed** at planning time. Use a supported Python version in a virtual environment, verify one read/write/read round trip, then pin that working release; use examples for the pinned version. No simulator dependency should be required to analyze an existing PCAP. |
| Data and storage | Local seed capture for development, self-recorded labeled captures for scoring, and one optional public nominal trace for external coverage. Allow several GB if extracting the public archive (about 670 MB compressed); it is not on the critical path. |
| Course requirements | Confirm submission format and identify the exact assigned PLC design-features paper for the final bibliography. |

**First session checklist**

1. Work from the repository root. The verifier scaffold is in `src/verifier/` and the example inputs in `examples/`. Create `testbed/`, `fixtures/`, `evaluation/`, and `reports/` as those stages begin. Keep the verifier and the data generator separately runnable.
2. Run `python --version`, `tshark --version`, and `dumpcap -D`. Confirm loopback capture actually works with a short recorded session, not just an interface listing. If capture is restricted, use a course-approved VM with capture permissions; offline parser development can proceed immediately from the seed.
3. Inspect the seed without changing it:

   ```sh
   tshark -r "/home/potato/Nextcloud/Work/College/Fall 2026/ICS/Labs/2/modbus_lab_capture.pcap" \
     -Y modbus -T fields -E separator='|' \
     -e frame.number -e tcp.stream -e mbtcp.trans_id -e mbtcp.unit_id \
     -e modbus.func_code -e modbus.reference_num -e modbus.word_cnt -e tcp.payload
   ```

   This command is for hand inspection of the small fixture, **not** the production packet parser. Frames 10–11 return offsets 0–1 with values 47 and **60**. Frames 17–18 write **9999** to offset 1 and acknowledge it. Frames 19–20 return 49 and **9999**. The reader and writer are different clients. Other unrelated coil traffic should not produce holding-register findings.

### 3. Build the isolated testbed and capture procedure

**Topology:** bind three independent server processes to `127.0.0.1`, ports `15020`, `15021`, `15022`; unit ID 1 on each. Map zero-based holding-register offset 1 on each server to `report_interval_s`. Give offset 0 a distinct sentinel so an indexing error is obvious. Start a maintenance client and a separate polling client using distinct TCP connections. Client ports may change between runs: the verifier must not depend on their numbers.

**Record one run:**

1. Reset the three simulated datastores to the scenario’s initial values. Start a fresh capture before the first client connection. Example filter: `dumpcap -i lo -f 'tcp portrange 15020-15022' -w run01.pcapng`. Configure TShark’s Modbus/TCP **Decode As** for all three nonstandard ports; verify that both normal and exception responses decode.
2. Have the poller read offsets 0–1; perform the scenario's ordinary maintenance operations; poll again where the scenario calls for it. Choose a **predefined order window** that includes these actions, e.g. a scheduled 60-second session, and use UTC timestamps. Keep one run per file. An early end to the capture is valid evidence of limited visibility.
3. Log what the harness did, server-side values and timestamps, and which observations were intentionally visible. Keep those logs **outside** the analyzer inputs. A state change known to the harness but invisible on the wire must receive an unresolved *evidence* label.
4. Stop capture cleanly. Save the order, map, capture, expected outcomes, and SHA-256 capture hash under a common run ID. Check the first run in Wireshark: the second word of the block read must correspond to offset 1.

### 4. Freeze input and output contracts

**`assets.csv`** — one row per monitored point. Use a stable asset ID, not a friendly name, as the join key:

```csv
asset_id,profile,server_ip,server_port,unit_id,offset,setting,units
AHU-A,hvac,127.0.0.1,15020,1,1,report_interval_s,s
AHU-B,hvac,127.0.0.1,15021,1,1,report_interval_s,s
AHU-C,hvac,127.0.0.1,15022,1,1,report_interval_s,s
```

**`order.csv`** — one row per intended asset and setting. Use a half-open interval `[start,end)`; sample times below are illustrative. Reject duplicate/conflicting rows, ambiguous maps, missing assets, invalid register values, or reversed windows with an actionable error.

```csv
order_id,start_utc,end_utc,asset_id,setting,expected_before,target
WO-17,2026-12-01T15:00:00Z,2026-12-01T15:01:00Z,AHU-A,report_interval_s,60,30
WO-17,2026-12-01T15:00:00Z,2026-12-01T15:01:00Z,AHU-B,report_interval_s,60,30
```

**Planned CLI contract** (to implement):

```sh
python -m verifier --pcap run01.pcapng --assets assets.csv --order order.csv --out reports/run01
```

Produce `assets.csv` (closeout summary) and `writes.csv` (one row per observed in-window write to a monitored setting) in the output directory. Include capture ID, endpoint/unit/offset, asset, scope, expected and observed values, acknowledgment status, readback finding, timestamps, writer endpoint, before/write/response/after frame references and reason for follow-up. Print a short processing summary including unsupported or unmatched transactions. Unknown endpoints belong in diagnostics, not in fabricated asset rows. Preserve raw frame numbers so `frame.number == N` opens the cited evidence in Wireshark.

### 5. Implement the evidence rules in order

1. **Decode.** Have TShark reassemble TCP and export a structured representation preserving each Modbus message and repeated fields (e.g. PDML). Verify field names against the installed dissector. Do not assume one packet equals one request, parse display-column prose, or treat a TCP ACK as a Modbus acknowledgment. Keep capture frame numbers and timestamps with decoded messages.
2. **Pair.** Identify server direction from the endpoint map. Within one TCP connection, match a response to an outstanding request by transaction ID, unit and compatible function; an exception uses the request function with its high bit set. Never pair across connections. Ignore duplicate transport retransmissions; mark unresolved or ambiguous pairings rather than guessing. Check that normal function 06 responses echo the requested address and value.
3. **Index observations.** A function 03 response contains values, not their starting address: recover it from the matching request and verify count/length. Store timestamped values by `(server IP, port, unit, offset)`. Use protocol offsets, not display conventions such as `40001`. Keep the read request and response references.
4. **Compare.** For an in-window write, use the last completed in-window read **before** the write request as its prior evidence. For readback, require a read requested **after** the write acknowledgment and completed before window end. Do not use an in-flight read, prior-session data, or a neighboring address. Identify intervening writes to the same point; do not assign one later readback to two writes. Flag observed unsupported write operations that may affect the point as a coverage limitation rather than claiming clean attribution.
5. **Separate the judgments.** Response: acknowledged, exception, or not observed. Value evidence: changed to requested value, same value observed, requested value observed but prior unknown, different value observed later, or unresolved. Order comparison: listed or unlisted, requested value matches order or differs, observed prior matches expectation or differs. A confirmed change to the wrong value is still a change, **not** completion of the order.
6. **Summarize.** Start with every listed asset, then add unlisted mapped assets with observed writes. For a simple single write, summarize its evidence directly. For repeated writes, retain every row; flag superseded attempts and distinguish the last observed value from the ordered target. Where evidence conflicts or a later attempt is unresolved, flag manual review rather than closing the job on an earlier successful write.
7. **Verify corner cases.** Use small fixtures for reused transaction IDs across clients, second-position block reads, a different unit or port with the same offset, exceptions, cutoff captures, out-of-window events, and unsupported messages. For cases the decoder cannot disambiguate, a diagnostic plus an unresolved finding is preferable to a false positive.

### 6. Run a defensible evaluation

Freeze rules after development. Run **five job types three times** with fresh connections and varied timings/values: 15 held-out sessions. For every session, score all listed assets plus all unlisted mapped assets with an in-scope write. Do not count idle unlisted assets as easy correct negatives. Vary offsets between profiles; adjust map and order together. Keep this corpus separate from the seed and development demo.

| Job type | Include across the three repetitions | What failure it exposes |
|---|---|---|
| Complete order | A and B changed; separate reader corroborates; a block read includes the target at position two | Correlating by writer only or using wrong word |
| Partial order | B omitted, rejected, or acknowledged with no valid readback | Conflating missing evidence and success |
| Same or unexpected value | Already at target; wrong value written and read back; prior value unknown | Treating “at target” as “changed as ordered” |
| Outside listed scope | C receives a write; vary whether readback corroborates it | Reporting only listed assets, or calling an acknowledgment a change |
| Ambiguous observation | Competing write, readback of wrong offset, or read issued before acknowledgment | Attributing unrelated or stale reads to a write |

**Answer key:** before scoring, record expected scope, response, evidence verdict, and follow-up per asset/write. Use the independent harness log for actual actions and manual PCAP inspection for observability. Review each disputed case at the cited frames. If an evaluation failure triggers a change to the rules, report the initial score and rerun; distinguish revised results from untouched test results.

**Baseline:** use the same orders, map, endpoints and window, but treat any normal acknowledgment of the requested target as proof the asset changed to it. For unlisted writes, likewise treat acknowledgment as proof of a change. Both methods must be scored on the same rows.

**Metrics to report, with raw counts:**

- Per-asset verdict accuracy = correctly classified asset outcomes / labeled asset outcomes. Define the expected labels before running.
- False change rate = positive change claims without supporting evidence / cases labeled without corroboration, including same-value writes. Show tool and baseline side by side.
- Coverage = reviewed assets with a usable before/after pair / reviewed assets. Include unresolved cases in the denominator and explain their causes.
- Scope reconciliation: count unlisted mapped assets with observed writes correctly surfaced, and intended assets with no observed write correctly retained. Manually verify all frame citations in the headline demo.

**Two transfer checks:** (1) run the unchanged tool against a second synthetic healthcare facilities profile, e.g. a sterile-processing support controller, with a different endpoint and offset; (2) run the decoding/transaction stage on a nominal capture from the public ICS_PCAPS release. Use an observed endpoint as an anonymous map if needed. Report transaction coverage, not healthcare or work-order accuracy. If it contains zero function 06 writes, report zero and retain the result; do not add a protocol to improve the score.

### 7. Ten-day schedule and checkpoints

Budget approximately **35–45 hours for one person**. Most uncertainty is in capture setup and dissector behavior; test those before building reports.

| Date | Action | Evidence required to move on |
|---|---|---|
| Mon Nov 30 | Set up workspace; read protocol spec; verify seed; freeze research question, inputs and labels. | Saved expected finding for frames 10–20 and sample WO-17. |
| Tue Dec 1 | Start two endpoints and both clients, then add C. Record first capture and separate ground-truth log. | Independent readback works on two endpoints, including a nonstandard port. If capture fails, move collection to approved VM; continue offline parser work. |
| Wed Dec 2 | Implement decode, request pairing and register-range expansion. | Recover 60 and 9999 at the correct offset in the seed. Reused transaction ID on another stream does not cross-match. |
| Thu Dec 3 | Implement per-write history, response classifications and work-order comparison. | Changed, same-value, exception, missing readback and absent intended write all have distinct outputs. |
| Fri Dec 4 | Finish CSV reports, capture references, ambiguity rules and three-asset example. | **MVP gate:** one command produces the A/B/C table with verifiable evidence. If behind, drop the external download first. |
| Mon Dec 7 | Freeze implementation; record and independently label held-out jobs. | 15 run bundles with manifests and keys; keys never passed to the verifier. |
| Tue Dec 8 | Run baseline and verifier. Inspect all disagreements and sample correct rows. | Counts, denominators and at least one example where the baseline overclaims. Report any misses honestly. |
| Wed Dec 9 | Run second profile and external nominal-trace check. | Record what transferred, what traffic was unsupported, and what was not observable. |
| Thu Dec 10 | Fix documented defects, rerun, and write final report. | Versioned results, limitations, source citations, and reproduction steps verified from a fresh directory. |
| Fri Dec 11 | Rehearse and package demo, code and evaluation. | Run with networking disabled on saved inputs; open two cited frames live; explain one unknown and one out-of-scope finding. |

### 8. Submission checklist

- [ ] Offline CLI, pinned/tested environment, clear error handling, and known-answer regression checks.
- [ ] Reproducible testbed scripts and a documented map/order pair; separate simulator requirements from analysis requirements.
- [ ] Self-generated captures with hashes, scenario descriptions, labels, and a shareable three-asset demo bundle. Link external data rather than repackaging a large archive.
- [ ] Evidence CSVs, baseline comparison, denominators, examples of uncertainty, and result of the second profile check.
- [ ] README: setup, one-command demo, expected output, how to open cited frames, and how to regenerate one evaluation run.
- [ ] Short report: problem, related work, method, data provenance, measured results, limitations, and implications for facilities maintenance closeout. Attribute the course capture separately.

**If time runs short:** keep the three-asset report, independent answer key, known-answer capture, held-out comparison, and frame citations. Cut a GUI, additional protocols, richer equipment simulation, and external-data expansion. The essential result is a reviewer-verifiable distinction between *what was intended*, *what was requested*, and *what was actually observed*.

### Resources

- [CDC: Air — Guidelines for Environmental Infection Control](https://www.cdc.gov/infection-control/hcp/environmental-control/air.html): healthcare ventilation context, not evidence of a hospital's register map.
- [Modbus Application Protocol Specification V1.1b3](https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf), §§6.3, 6.6 and 7: reads, write echo, and exception responses.
- [Modbus Messaging on TCP/IP Implementation Guide](https://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf): transaction identifier, unit identifier and request/response pairing.
- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) and [Wireshark Modbus field reference](https://www.wireshark.org/docs/dfref/m/modbus.html): decode-as, saved-capture processing and field selection.
- [PyModbus documentation](https://pymodbus.readthedocs.io/) and [project examples](https://github.com/pymodbus-dev/pymodbus/tree/dev/examples): local TCP server and client foundations; use the examples matching the installed release.
- [Frazão et al., ICS_PCAPS Modbus/TCP release](https://github.com/tjcruz-dei/ICS_PCAPS/releases/tag/MODBUSTCP%231): external nominal traffic in `captures1_v2.zip`, `clean` folder. Dataset paper DOI: [10.1007/978-3-030-05849-4_19](https://doi.org/10.1007/978-3-030-05849-4_19).
