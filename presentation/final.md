---
marp: true
theme: default
size: 16:9
paginate: true
title: "Acknowledgement vs Observed Behavior"
author: Donovan Cheng
description: "Verifying healthcare facilities maintenance from passive Modbus/TCP captures"
style: |
  section { color: #172f40; background: white; font: 32px/1.4 Arial, sans-serif; padding: 64px 84px; }
  h1, h2 { color: #006c68; font-family: Arial, sans-serif; line-height: 1.15; }
  h1 { font-size: 66px; }
  h2 { font-size: 47px; margin: 0 0 32px; }
  strong, section::after { color: #006c68; }
  section::after { font-size: 18px; }
  blockquote { background: #eaf4f1; color: #172f40; border-color: #006c68; padding: 14px 24px; margin-top: 32px; }
  table { display: table; width: 100%; font-size: 29px; }
  th { background: #eaf4f1; text-align: left; }
  table td, table th { padding: 14px 18px; }
  li + li { margin-top: 20px; }
  section.findings table td, section.findings table th { padding: 5px 18px; }
  section.cover { text-align: center; }
  section.cover h1 { border-bottom: 2px solid #006c68; padding-bottom: 24px; }
  section.flow ol { display: flex; list-style: none; padding: 0; gap: 48px; }
  section.flow li { flex: 1; margin: 0; position: relative; background: #eaf4f1; padding: 24px; font-size: 27px; }
  section.flow li strong { display: block; margin-bottom: 12px; font-size: 32px; }
  section.flow li + li::before { content: "→"; position: absolute; left: -44px; top: 38%; font-size: 40px; color: #006c68; }
  section.shell marp-pre { background: #122b39; color: #f4faf9; border: none; padding: 18px 28px; font: 24px/1.24 monospace; }
  section.shell h2 { margin-bottom: 8px; }
  section.shell p { font-size: 25px; margin: 0 0 16px; }
  section.shell marp-pre:first-of-type { color: #97ebcf; margin-bottom: 0; border-radius: 12px 12px 0 0; padding-bottom: 8px; }
  section.shell marp-pre:last-of-type { margin-top: 0; border-radius: 0 0 12px 12px; padding-top: 0; }
  section.shell code { display: block; white-space: pre; overflow: hidden; }
  @media screen and (prefers-reduced-motion: no-preference) {
    section.shell:is(.bespoke-marp-active *) marp-pre:first-of-type code { animation: type 1s steps(11) both; }
    section.shell:is(.bespoke-marp-active *) marp-pre:last-of-type code { animation: output 5.2s steps(13) 1s both; }
  }
  @keyframes type { from { width: 0 } to { width: 11ch } }
  @keyframes output { from { clip-path: inset(0 0 100% 0) } to { clip-path: inset(0) } }
---

<!-- _class: cover -->
<!-- _paginate: false -->

# Acknowledgement vs Observed Behavior

Verifying healthcare facilities maintenance  
from passive Modbus/TCP captures

**Donovan Cheng**  
CS 480 · Industrial Control Systems Security

<!-- Ask: If two controllers both reply OK, would you close the work order? -->

---

## Motivation: what does the next shift need to know?

After a hospital maintenance window, the incoming facilities team needs to know which controller settings still need checking.

- **Close too soon** and an unverified setting may go unnoticed.
- **Recheck everything** and the team repeats work the recording already documents.

> A useful handoff names the controller, explains the uncertainty and points to the evidence.

<!-- The simulated job changes how often air-handling units report their status. The goal is to focus follow-up on specific units without contacting equipment during the review. -->

---

## Problem statement

A Modbus write acknowledgment repeats the requested value. It cannot tell us whether the value was already there or what the controller reported afterward.

**Given a work order, an asset map and a packet capture, can we determine:**

- Which listed controllers show the requested change?
- Which items lack enough evidence to close?
- Which other mapped controllers received writes outside the order?

<!-- Each decision should be traceable to the recorded packets. An unlisted write calls for reconciliation, not an assumption about authorization. -->

---

<!-- _transition: fade -->

## Would you close this work order?

Two simulated air-handling units should report their status every **33 seconds** instead of every **60 seconds**.

| Controller | Before | Requested | Write response |
|---|---:|---:|---|
| AHU-A | 60 s | 33 s | Acknowledged |
| AHU-B | 60 s | 33 s | Acknowledged |

> What would you want to see before signing off?

<!-- Pause for an answer. This is partial-3, a recorded testbed session. The setting controls telemetry, not airflow or room pressure. -->

---

## A later read changes the decision

The write response repeats the request. A separate read tells us what the controller reports afterward.

| Controller | Write response | Later read | Decision |
|---|---|---|---|
| AHU-A | Acknowledged | **33 s** | Close this item |
| AHU-B | Acknowledged | None captured | **Keep open** |

> B may have changed. The recording leaves that question open.

<!-- A fresh poll could help the next shift. It cannot add evidence to the original maintenance window. -->

---

<!-- _class: flow -->

## How the verifier reviews a job

1. **Inputs** The work order defines intent. The asset map identifies controllers. The capture records traffic.
2. **Offline verifier** TShark decodes packets. Python matches reads and writes, then checks them against the order.
3. **Reports** One CSV summarizes each asset. A second lists every write attempt and its packet numbers.

The verifier works from saved files. It never contacts the equipment.

<!-- The asset map links a server, port, unit and register to a named setting. The simulator's event log and final state are withheld. -->

---

## Docker testbed: four containers, one network

Docker Compose starts three controllers with independent registers. They share one loopback interface with the **session container**.

| Controller container | AHU-A | AHU-B | AHU-C |
|---|---|---|---|
| Modbus/TCP port | 15020 | 15021 | 15022 |

The session runs a maintenance writer, a separate poller and **tcpdump** to record their traffic.

> No controller ports are published. One capture sees all three controllers.

<!-- AHU-A has no external network. B, C and session join A's network namespace. The controllers share a network interface, not register state. The separate dashboard publishes HTTP on 8765 and needs no connection to the fleet. -->

---

## Inside Docker: run work order WO-17

This three-controller test asks for **A and B only** to change from **60 to 30 seconds**. C is in the inventory but outside the order.

* **Read:** The poller sees 60 on A, B and C.
* **Write:** The maintenance client deliberately writes 30 to all three. Each controller echoes 30.
* **Read again:** The poller checks only A and C. Both report 30.
* **Decide:** Close A, keep B open and reconcile C’s unlisted change.

<!-- Advance through the scenario. testbed/record.sh waits for the controllers to be healthy before starting the session. tcpdump records the poller and writer on separate TCP connections. WO-17 is a development example, separate from the scored partial-3 case with a target of 33 seconds. -->

---

<!-- _class: flow -->

## From Docker capture to offline evidence

1. **Record** The session runs tcpdump during the job. It stops recording before checking the final state of all three controllers.
2. **Export** The session streams an archive to the host. The host checks the capture’s SHA-256 digest and removes the test containers.
3. **Analyze** The verifier reads only the capture, asset map and work order. The final register values stay with the evaluator.

> B reports 30 after recording stops. The verifier still has to leave B open.

<!-- The host saves each run in its own folder. The dashboard can import these bundles through a read-only mount in full-catalog mode. Expected evidence labels for the evaluation jobs were defined before recording, not inferred from final values. -->

---

<!-- _class: flow -->

## How the dashboard runs an analysis

1. **Browser** The reviewer selects a recording, previews the work order and starts the analysis.
2. **Python server** The server checks the capture checksum and runs the same verifier used in the terminal.
3. **Saved run** The server saves the inputs and reports together. Each packet link opens that run’s capture.

> The dashboard can replay a job with all three simulators stopped.

<!-- The browser and terminal share a file-backed run manager. The server publishes a run only after successful analysis. Selecting a cited frame invokes TShark again on the saved PCAP. -->

---

## How does Modbus identify a register?

A register is a numbered 16-bit value. In this simulation, **offset 1** stores the reporting interval in seconds.

| Modbus operation | Request | Normal response |
|---|---|---|
| 06 · Write one register | Set offset 1 to 33 | Offset 1, value 33 |
| 03 · Read two registers | Start at offset 0 | Values: 47, **33** |

> The read response omits the starting address. The request tells us that the second value belongs to offset 1.

<!-- The first register holds a known marker, 47. It helps expose a decoder that always takes the first word of a block. -->

---

## How does the verifier match packets?

Two clients can use the same transaction number. Their replies must stay on the right TCP connection.

1. **Pair request and reply** by TCP stream, transaction ID and unit ID. Check that the function matches.
2. **Identify the setting** by server address, port, unit ID and register offset.
3. **Join observations** at that setting, even when a separate monitoring client performs the later read.

<!-- If outstanding requests share one key, the verifier discards ambiguous replies instead of guessing. -->

---

## Which read belongs to the write?

Follow **AHU-A** through the recorded packets.

* **Frame 9 · Before** — The controller reports 60 seconds.
* **Frames 11 and 13 · Write** — The client requests 33. The controller echoes 33.
* **Frames 15 and 16 · Readback** — A new read starts after the echo and returns 33.

<!-- Advance once per step. Modbus function 06 echoes the address and value. Function 03 returns values; its request identifies the register range. A read already in flight at the echo cannot verify this write. An intervening write also breaks attribution. -->

---

## When does a later read count?

Consider a write that changes the interval from **60 to 33 seconds**.

| Events in capture order | Can the read verify the write? |
|---|---|
| Echo 33 → request read → receive 33 | **Yes.** The new read confirms 33. |
| Request read → echo 33 → receive 33 | No. The read started too early. |
| Echo 33 → write 34 → read 34 | No. A new write intervened. |

> Multiple writes trigger a review. The report keeps every attempt.

<!-- These are independent examples for the same register. A read of a neighboring register cannot stand in for a missing readback. -->

---

<!-- _class: findings -->

## How the verifier classifies a write

Each example starts with the same **acknowledged write of 33 seconds**.

| Before | Later reading | Evidence finding |
|---|---|---|
| 60 s | 33 s | **Change corroborated** |
| 33 s | 33 s | Same value observed |
| Unknown | 33 s | Requested value observed; prior unknown |
| 60 s | 45 s | Readback differs from the request |
| 60 s | Missing | Acknowledged; outcome unresolved |

> A verified change to 33 s still misses an order for 30 s.

<!-- These are write-level findings for a valid echo. An exception is recorded as a response, not an acknowledgment. At the asset level, no observed write and multiple attempts also have distinct findings. Return to partial-3 for the terminal replay. -->

---

<!-- _class: shell -->

## Terminal demo: replay a maintenance job

Simulated shell · Recorded session **partial-3** · Frame numbers refer to the saved capture.

```text
$ make demo
```
```text
bash scripts/demo.sh
traffic.pcap: OK
Order: partial-3 | 2 assets | 2 write attempts

AHU-A (listed) | report_interval_s | order: 60 -> 33 s
  Before: 60 s (frame 9) | Write: 33 s (frame 11)
  Reply: acknowledged (frame 13) | Readback: 33 s (frame 16)
  Finding: change corroborated

AHU-B (listed) | report_interval_s | order: 60 -> 33 s
  Before: 60 s (frame 31) | Write: 33 s (frame 33)
  Reply: acknowledged (frame 35) | Readback: none
  Finding: acknowledged; no attributable readback
```

<!-- Let the output appear. Compare A's readback in frame 16 with B's last reply in frame 35. The live command also prints the capture and report paths. -->

---

## Demo: inspect the evidence

Open **partial-3** in the dashboard and run the verifier.

| Evidence | AHU-A | AHU-B |
|---|---|---|
| Prior reading | Frame 9: 60 s | Frame 31: 60 s |
| Write and echo | Frames 11 / 13 | Frames 33 / 35 |
| Later reading | **Frame 16: 33 s** | **No readback** |

> Compare frame 16 on A with frame 35 on B. Both show 33, but only one is a read.

<!-- Before presenting, run make dashboard from the repository root and open http://localhost:8765. Expand both assets. Inspect A's read request 15 and response 16, then B's echo 35. If the dashboard is unavailable, walk through the table instead. -->

---

## How we tested the verifier

Three simulated controllers, a maintenance client and a separate reader ran on an isolated network.

- **15 recorded jobs:** complete, partial, unexpected value, outside scope and ambiguous evidence.
- **Expected findings** were written before recording. The verifier never saw the answer key.
- **Baseline:** use the same packets and order, but accept an acknowledged target as proof of change.

<!-- Each family has three runs. The third controller is mapped but unlisted. An unlisted write should prompt reconciliation, not an accusation. The baseline also recognizes exceptions, missing writes and wrong targets. -->

---

## What did readback add?

| Across 15 simulated jobs | Acknowledgment only | Verifier |
|---|---:|---:|
| Correct asset findings | 25 / 33 | **33 / 33** |
| Unsupported change claims | 9 / 10 | **0 / 10** |

Only **25 of 33** asset cases had both a prior reading and a later reading for the same write.

> Correctly reporting uncertainty counted as a correct finding.

<!-- The first row scores scope and verdict together. The second counts claims among ten write attempts without evidence of change. One asset had two attempts, which explains nine false claims but eight incorrect asset findings. The second profile is scored separately. -->

---

## What the evidence can establish

- A controller reported a particular value at a particular time.
- A mapped controller received a write outside the listed work order.
- A listed item still needs verification.

The packets alone cannot establish authorization, persistence or physical effects.

> These results describe a small simulated dataset. No hospital traffic was collected.

<!-- All 15 jobs include a normal change on A. The same author designed the scenarios and the tool. A public nominal trace contained write replies without captured requests, so it could not support a closeout score. -->

---

## Would you close the ticket?

**AHU-A:** Close the item. The recorded value went from 60 to 33 seconds.

**AHU-B:** Keep the item open. Ask for another observation.

> An acknowledgment tells us what the controller accepted. A later read tells us what it reported.

**Questions?**

<!-- Sources: docs/report/main.pdf, docs/RESULTS.md, evaluation/first-pass.json, and Modbus Application Protocol Specification V1.1b3 sections 6.3 and 6.6. -->
