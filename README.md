# Exposure

Team: **Hollowbit** (one person)
Track: **exposure** (Starfield Labs × BAND Dark Factory Hackathon)

Everything in the stage folders was written by four AI seats working together in one Band
Desktop session. Following sending of the initial message, the only further human
communications within that session relate to system or service problems, and do not provide any
information relating to the work. I stepped in on occasions to fix those problems, and I made
one mistake which allowed the AIs to view my own check results. `FACTORY.md` lists all of this.

## Result

| Stage | Commit | Official harness |
|---|---|---|
| 1 | `42b5ffd` | pass |
| 2 | `905671d` | pass |
| 3 | `1bce112` | pass |
| 4 | `e08b9a5` | fail, not finished |

All models were open-weight and free of charge: $0 spent.

## The factory

A **Coordinator** plans and closes each stage. An **Implementer** develops. A **Verifier** also
develops, and creates its own verification code based on the specification. A **Reviewer**
accepts or rejects a specific committed version. A stage is closed only when a seat other than
the original developer has verified it and the organizer's checking process accepts it. For full
details, costs and problems, see `FACTORY.md`.

## Exploring this work

| Path | What |
|---|---|
| `stage-1/` to `stage-4/` | One self-contained service for each stage, with its own `Dockerfile` and `RUN.md` plus source code. |
| `mandates/` | One file per AI seat detailing its harness and model, what it owns, and when and how work is passed on or rejected. |
| `FACTORY.md` | Instructions to establish the factory, key decisions and their costs, timings and number of tokens used, and information on problems. |
| `room.json` | Full session information, as downloaded from Band. |
| `usage.json` | Output of `python -m harness usage`. It cannot read OpenCode seats, so their token totals are in `FACTORY.md`. |

## Executing a stage

Exact commands for doing so are given in each stage's `RUN.md`. Basically:

```sh
cd stage-3
docker build -t exposure-stage-3 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
curl -s localhost:8080/health
```

## Check it

With a working copy of `starfield-buildathon-2026`:

```sh
.venv/bin/python -m harness check <this repo> --track exposure
.venv/bin/python -m harness run --track exposure --repo <this repo> --stage N --mode isolated --out <new folder>
```
