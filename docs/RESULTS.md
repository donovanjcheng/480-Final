# Maintenance closeout: results and limitations

**Question:** Can a facilities investigator use one work order and passive network evidence to distinguish a corroborated controller change from an acknowledged request? On the isolated three-controller testbed, yes: the verifier classified all 33 reviewed asset outcomes, including unresolved ones. It never inferred that a change happened merely because the server echoed a request.

## Method

The verifier was frozen at `fa926f8`. The scenario definitions and evaluator labels were committed at `5362e45` before collecting and scoring the evaluation captures. We used five job types (complete, partial, same/unexpected value, outside scope, ambiguous evidence), three runs each. Targets varied from 31 to 33 seconds. Each job used fresh client connections; register state was initialized outside the capture. Partial jobs included an omitted write, a normal protocol exception on a read-only point, and an acknowledged write without readback. Ambiguous jobs included two successive writes, polling the wrong offset, and polling only before the write. In-flight read timing is covered separately by a regression test.

The scenario harness recorded actual operations and final register state separately from the input PCAP. Expected **evidence** verdicts were specified by scenario, not inferred from final controller state. The analyzer received only the PCAP, asset map, and order. Both methods used the same decoded transactions, map, listed assets, and time window: the comparison isolates the value of requiring readback, not competing packet decoders. Development captures were excluded. The case author and tool developer were not independent evaluators.

| Metric | Verifier | Acknowledgment-only baseline |
|---|---:|---:|
| Correct asset outcome (scope and verdict) | 33/33 | 25/33 |
| False change claims among writes without evidence of change | 0/10 | 9/10 |
| Assets with a usable prior value and readback for the same write | 25/33 | Same source traffic |

There were 33 reviewed **assets across jobs** (30 listed, three unlisted) and 33 **write requests**. These totals coincide: one listed asset had no write; another had two. All three unlisted assets with writes were surfaced, as was the one listed asset with no observed write. The baseline received credit for recognizing exceptions, absent writes and wrong target values. For the write-level metric, an acknowledgment of a same-value write is still a false change claim. One failed asset can have two such claims; hence eight incorrect baseline asset verdicts but nine false write claims.

**Evidence examples.** In `partial-2`, AHU-B’s write request (frame 33) received exception 2 (frame 35); the verifier did not count a change. In `ambiguous-1`, AHU-B received two writes (frames 33 and 37) before the read at frames 39–40. That read supports the later requested value; assigning it to the earlier write would be wrong. The investigation report preserves both attempts and marks the asset for review.

## Transfer and external check

- **Second simulated equipment profile, scored separately:** SPD-01, a sterile-processing support point on port 15023, unit 1, offset 8. The same verifier read 60 (frame 9), saw the write of 45 acknowledged (frame 13), and saw 45 on readback (frame 16): **1/1** asset classified correctly. This tests address/profile configurability, not vendor interoperability.
- **Independent nominal traffic:** [Frazão et al., ICS_PCAPS release](https://github.com/tjcruz-dei/ICS_PCAPS/releases/tag/MODBUSTCP%231), `captures1_v2.zip` → `captures1_v2/clean/eth2dump-clean-0,5h_1.pcap`. At anonymized analysis point `172.27.224.250:502`, unit 1, offset 6, TShark decoded 5,751 function 03 requests and 5,751 responses across the server, plus **621 function 06 response messages but zero corresponding captured write requests**. No attributable write timeline could be built; a readback rate with zero candidate writes is undefined. This is a capture-coverage result, not an accuracy score or evidence that writes never occurred.
- **Correction after the external check:** the frozen decoder continued treating a reused transaction ID as ambiguous even after all overlapping requests had received responses. `ac62a7d` discards the ambiguous replies and resumes pairing after they drain. A captured single-register echo without its request also now interrupts readback attribution for the affected point. On the external trace the revised decoder flagged 8 overlapping requests, discarded 9 ambiguous responses, and retained the 621 unpaired responses. Replaying the archived jobs after the correction produced the **same scores as the first pass**. The replay is not a second independent evaluation.

To verify the public result after extracting the named member, run `.venv/bin/python evaluation/public_trace.py /path/to/trace.pcap`. The script checks the member SHA-256 before counting. The public capture is not redistributed. The [README](../README.md#replay-the-evaluation-without-docker) gives the independent command to replay the self-generated corpus; [first-pass scores](../evaluation/first-pass.json) include every job.

## What the result does and does not support

The 33/33 result applies to a small designed collection, not a hospital-wide accuracy estimate. All 15 jobs include a normal change on A; repeats are not independent samples of real maintenance practices. The asset map and order are assumed accurate. Traffic must be visible, unencrypted IPv4 Modbus/TCP, with an identifiable server and mapped holding register. The output describes what a controller reported at the times observed. It does not establish identity, authorization, mechanical effects, persistent configuration, or the correctness of the real work order. An unlisted change calls for reconciliation, not an allegation.

**Sources:** [Modbus Application Protocol Specification, §§6.3, 6.6, 7](https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf) for the evidence rules; [CDC environmental control guidance](https://www.cdc.gov/infection-control/hcp/environmental-control/air.html) for the facilities setting; [PLC Control Logic Attacks by Design, Not by Chance](https://cina.gmu.edu/publications/charlie-charlie-charlie-on-industrial-control-systems-plc-control-logic-attacks-by-design-not-by-chance/) for related PLC design research. Healthcare examples here are simulated; neither public dataset nor course fixture is hospital operational traffic.
