# Exposure Stage 2

The service uses Python's standard library and SQLite; it needs no runtime network access or package installation. The operations dashboard is served at `/dashboard` and uses only same-origin API requests and inline assets.

## Build and run

From this directory:

```sh
docker build -t exposure-stage-2 .
docker run --name exposure-stage-2 \
  -e PORT=8080 \
  -p 8080:8080 \
  -v exposure-stage-2-data:/data \
  exposure-stage-2
```

Check readiness with:

```sh
curl http://127.0.0.1:8080/health
```

The container reads `PORT` (default `8080`) and stores its durable database at `EXPOSURE_DB` (default `/data/exposure.db`). The named volume preserves committed responses across an abrupt `docker restart exposure-stage-2`; restarting the same container also preserves `/data` without the volume.

To run directly on a machine with Python 3.11 or newer:

```sh
EXPOSURE_DB=./exposure.db PORT=8080 python3 server.py
```

`POST /_test/reset` initializes a fixture as specified in Stage 1. `GET /_test/export` and `POST /_test/import` provide authenticated-by-integrity state transfer documents; neither test endpoint requires a caller token.
