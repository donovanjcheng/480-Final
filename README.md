# Healthcare facilities maintenance verifier

CS 480 Track B project: compare a maintenance work order with passive Modbus/TCP evidence and report, per controller, what was requested, acknowledged, and observed on readback.

**Result:** on 15 held-out simulated maintenance sessions the verifier correctly classified 33/33 asset outcomes, versus 25/33 for the acknowledgment-only baseline. See the [results and limitations](docs/RESULTS.md) or replay the shipped captures below.

## Interactive evidence dashboard

Run `mkdir -p runs` then `docker compose up -d --build --wait dashboard` from the
repository root and open **http://localhost:8765** on the Docker host, or
**http://<host-ip>:8765** from another machine on its network. The dashboard
is published on all host IPv4 interfaces; restrict port 8765 to trusted clients
with a firewall (the UI has no login). Select a capture, run the real
verifier, expand per-asset timelines, inspect cited packets, and download the
original reports. The presentation view lists only `partial-3`; opt into
`DEMO_ALL_SOURCES=1` for other archived cases or fresh testbed bundles.

Implementation: [`demo/`](demo/README.md).

## Run or package the release

To run the **offline demo from the release ZIP**, use a Linux machine with Python 3.10+, venv support, Make, Bash, tar, sha256sum and TShark. From the extracted project directory:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps wheels/*.whl
make demo
```

This prints both closeout decisions and the location of the evidence PCAP. No Docker or internet connection is needed. The source checkout does not contain `wheels/`; use the developer setup below instead.

To package a committed version, run `make release` from a clean checkout after developer setup. The build requires `git`, `zip`, `unzip`, and access to the Python build backend. It produces a commit-identified ZIP and SHA-256 file under `dist/` **after** installing the bundled wheel offline and replaying the demo, tests, and evaluation in a fresh extraction. Check delivery integrity with `sha256sum -c *.zip.sha256` in the delivery directory.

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

- [Written report (PDF)](docs/report/main.pdf): IEEE conference-format paper · [LaTeX source](docs/report/main.tex). Rebuild with `make report` (needs `latexmk`; `IEEEtran.cls` is bundled).
- [Execution plan](docs/ACTION_PLAN.md): testbed, protocol scope, evidence rules, evaluation and schedule.
- [Example asset map](examples/assets.csv) and [work order](examples/order.csv): a three-controller fleet with two intended changes. Timestamps are illustrative.

## Developer setup

From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m verifier --help
```

The package lives in `src/verifier/`. The analyzer uses TShark to read captures offline; a simulator is only needed to generate test data. See the execution plan for those prerequisites.

## Analyze a recorded session

With TShark on `PATH` and `run` set to the bundle directory printed by `testbed/record.sh`:

```sh
.venv/bin/python -m verifier --pcap "$run/traffic.pcap" --assets "$run/assets.csv" \
  --order "$run/order.csv" --out "reports/$(basename "$run")/closeout"
```

Use a new output directory. `assets.csv` in that directory lists intended assets (even with no observed write) and unlisted assets with observed writes. Its `write_frames` link to `writes.csv`, which separates each request from its response and its later readback. Multiple attempts require manual review. The order window is `[start,end)`; transactions crossing its boundaries may have insufficient evidence.

For the capture-wide timeline alone, omit `--order` and `--out` to print CSV. Input is IPv4 Modbus/TCP; map one holding register per asset. Read values come from function 03; acknowledged writes require a matching function 06 echo. Neither mode reads the scenario log.

Run `.venv/bin/python -m unittest discover -s tests` to check the decoder against a small recorded WO-17 fixture and transaction-order edge cases.

## Replay the evaluation without Docker

After developer setup, from the repository root:

```sh
replay=$(mktemp -d)
tar -xzf evaluation/held-out.tar.gz -C "$replay"
.venv/bin/python evaluation/score.py "$replay" "$replay/report"
cmp "$replay/report/scores.json" evaluation/first-pass.json
```

The archive contains the self-generated PCAPs, order and register maps, and separate evaluator keys. Reports include frame citations. For a quick demo compare `$replay/report/partial-3/assets.csv` against its `writes.csv`: the two listed endpoints both acknowledge the target, but only A has readback. To record fresh data instead, use `run=$(testbed/record.sh evaluation)` and pass `"$run"` to `evaluation/score.py`. Score the external nominal trace separately as described in the results.
