# Healthcare facilities maintenance verifier

CS 480 Track B project: compare a maintenance work order with passive Modbus/TCP evidence and report, per controller, what was requested, acknowledged, and observed on readback.

**Status:** proposal and project scaffold. The Python entry point supports help and version reporting; capture analysis and the testbed are planned.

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
