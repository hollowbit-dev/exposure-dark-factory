# Exposure — a Band factory build

Track: **exposure** (Starfield × BAND Dark Factory).

This repository is the output of a Band Desktop room with four seats: a **Coordinator**
that plans, splits the work, runs the organizer harness and closes each stage; an
**Implementer** that builds each stage's service; a **Verifier** that writes an
independent contract checker from the same specification and runs it against the
implementer's committed revision; and a **Reviewer** that checks out the named revision
and approves or rejects it. The mandates for those seats are in `mandates/`.

## How to read this repository

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | One folder per completed stage. Each is a complete, buildable service — its own `Dockerfile`, `RUN.md` and source — carrying that stage's requirements only, copied forward from the folder before it. |
| `mandates/` | One `.<seat>.md` per seat: the harness and model it runs, what it owns, how it hands off, when it rejects. |
| `FACTORY.md` | How the factory works, the design choices behind it and what they cost, and how it catches bad work. |
| `room.json` | The room session, downloaded from Band. |
| `usage.json` | Token use per model, from `python -m harness usage`. |

A stage folder is graded by building its `Dockerfile` and starting the image with
`-e PORT=<port>`, then exercising only its HTTP behaviour. Nothing in a stage folder
needs network access at run time.

## Building and running a stage

Each stage folder's `RUN.md` has the exact commands. In short:

```sh
cd stage-1
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
curl -s localhost:8080/health
```

## The service

Exposure tracks which software an organization's deployments run, which published
advisories that software is exposed to, and which upgrades to make each day with the
maintenance time available. It answers over HTTP only; it does not run the fleet.
State survives a restart of the container, including one that gives the process no
chance to shut down.

## Checks

From the kickoff checkout of `starfield-buildathon-2026`:

```sh
.venv/bin/python -m harness run --track exposure --repo <this repo> --stage N --out <new folder>
.venv/bin/python -m harness run --track exposure --repo <this repo> --stage N --mode isolated --out <new folder>
```

## Stage status

- `stage-1/` — in progress: implementer service committed, verifier checker and
  reviewer verdict pending. Filled in when the stage closes.
