# Maintenance Evidence dashboard

A local web dashboard for the real offline verifier. It previews work orders,
runs archived or imported captures, preserves every write attempt, and displays
the verifier's original findings. Click frame references to inspect the original
PCAP with TShark. Download the inputs, capture, checksum, and both CSV reports.

## Start with Docker Compose

From the repository root:

```sh
mkdir -p runs
docker compose up -d --build --wait dashboard
```

Open **http://localhost:8765**. Select **partial-3**, inspect the order, and click
**Analyze capture**. Expand A and B; select **Frame 16** under A's later reading.

To run the analysis from a second terminal instead:

```sh
docker compose exec -T dashboard python -m demo run --source archive:partial-3
```

In the browser, **Refresh sources & runs**, then select the printed run ID.

## Files

| File | Responsibility |
|---|---|
| `server.py` | HTTP API, source selection, checksum checking, verifier subprocess, atomic report publication, frame inspection, terminal runner |
| `web/index.html` | Accessible page structure |
| `web/app.js` | Input preview, analysis controls, history, findings, expandable timelines, downloads |
| `web/style.css` | Local, responsive teal/navy presentation styling |
| `Dockerfile` | Python + compatible TShark image, non-root process |
| `Dockerfile.dockerignore` | Dashboard-specific image inputs; keeps testbed build context independent |

No JavaScript framework, external font, CDN, simulator connection, or third-party
Python package is needed by the dashboard. The existing verifier is installed
in the image and remains responsible for every evidence finding.

## HTTP interface

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Decode a known fixture to check TShark raw Modbus support; 503 on failure |
| GET | `/api/sources` | Archived scenarios and readable incoming bundles |
| POST | `/api/preview` | `{"source":"archive:partial-3"}` → order and map, no findings |
| POST | `/api/runs` | Same body → run the verifier and return the completed report (201) |
| GET | `/api/runs` | Completed run list, newest first |
| GET | `/api/runs/<id>` | Full report, including original CSV field values |
| GET | `/api/runs/<id>/frames/<number>` | TShark detail for a frame cited by that report |
| GET | `/api/runs/<id>/downloads/<artifact>` | `capture`, `map`, `order`, `checksum`, `assets`, or `writes` |

Errors are JSON with an `error` string. Analysis requests wait for the subprocess
to finish (120-second timeout); the UI shows a busy state. Packet inspection has
a 30-second timeout. This is a local demo service for bounded capture bundles,
not a multi-user streaming monitor.

Run integration and decoder checks from the repository root:

```sh
.venv/bin/python -m unittest discover -s tests
```
