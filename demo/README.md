# Maintenance Evidence dashboard

A local web dashboard for the real offline verifier. **Presentation mode shows
only `partial-3`** , plus its newest
completed run; other evaluation and imported capture sources remain on disk,
outside the presentation UI. It
previews work orders, preserves every write attempt, and displays
the verifier's original findings. Click frame references to inspect the original
PCAP with TShark. Download the inputs, capture, checksum, and both CSV reports.

## Start with Docker Compose

From the repository root:

```sh
mkdir -p runs
docker compose up -d --build --wait dashboard
```

Open **http://localhost:8765** on the Docker host, or
**http://<host-ip>:8765** from another machine on its network. Compose
publishes port 8765 on all host IPv4 interfaces; allow only trusted clients
through the host firewall because the UI has no login. Select **partial-3**,
inspect the order, and click
**Analyze capture**. Expand A and B; select **Frame 16** under A's later reading.

To run the analysis from a second terminal instead:

```sh
docker compose exec -T dashboard python -m demo run --source archive:partial-3
```

In the browser, **Refresh sources & runs**, then select the printed run ID.

To explore all archived jobs or import fresh bundles, opt into the full source
catalog explicitly:

```sh
DEMO_ALL_SOURCES=1 docker compose up -d --force-recreate --wait dashboard
```

Set `DEMO_ALL_SOURCES=0` when recreating the container for the presentation.
Neither mode deletes capture files or reports; the source and run lists are
filtered at the server. Other-source reports are also blocked from direct API
requests in presentation mode.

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
| GET | `/api/sources` | Presentation capture by default; full catalog only with `DEMO_ALL_SOURCES=1` |
| POST | `/api/preview` | `{"source":"archive:partial-3"}` → order and map, no findings |
| POST | `/api/runs` | Same body → run the verifier and return the completed report (201) |
| GET | `/api/runs` | Visible completed runs, newest first (presentation mode shows only the newest `partial-3` run) |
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
