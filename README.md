# Healthcare facilities maintenance verifier

CS 480 Track B project: compare a maintenance work order with passive Modbus/TCP evidence and report, per controller, what was requested, acknowledged, and observed on readback.

**Status:** the three-controller testbed and WO-17 capture session are implemented. The offline verifier is still a scaffold.

## Generate a three-controller capture

From the repository root, with Bash, Docker Engine, and Docker Compose available:

```sh
run=$(testbed/record.sh)
ls "$run"
```

The script builds a venv-based image, starts fresh AHU-A/B/C containers, waits for them to listen, records the session, checks the capture hash and tears down its own stack. The first build needs internet access. No host Python packages or host capture privileges are required. Each controller has its own volatile register bank on ports 15020–15022 respectively, unit 1: offset 0 is a sentinel (`47`), and offset 1 is the simulated reporting interval (initially `60`). They share an isolated loopback namespace with no published ports.

WO-17 lists A and B. The simulated technician writes `30` to A, B, and C. The independent poller reads all three before the writes but reads only A and C afterward. Inspect the capture with TShark:

```sh
tshark -r "$run/traffic.pcap" -d tcp.port==15020-15022,mbtcp \
  -Y modbus -T fields -e frame.number -e tcp.stream -e _ws.col.Info
```

Use `traffic.pcap`, `order.csv` (actual UTC window), and `assets.csv` as analyzer inputs. `ground-truth.json` is evaluator-only: it includes the final values read **after capture stopped**. In particular, B's actual change is known to the harness but not corroborated by the capture. Bundles go to unique ignored directories under `runs/`; save any needed for submission elsewhere before clearing `/tmp`.

To keep the controllers running for local development, use `docker compose build ahu-a` followed by `docker compose up -d --wait ahu-a ahu-b ahu-c`; use `docker compose down` to stop them. The recording script creates its own separate project and never resets this development fleet.

## Start here

- [Execution plan](docs/ACTION_PLAN.md): testbed, protocol scope, evidence rules, evaluation and schedule.
- [Example asset map](examples/assets.csv) and [work order](examples/order.csv): a three-controller fleet with two intended changes. Timestamps are illustrative.

## Developer setup

From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m verifier --help
```

The package lives in `src/verifier/`. The planned analyzer uses TShark to read captures offline; a simulator is only needed to generate test data. See the execution plan for those prerequisites.
