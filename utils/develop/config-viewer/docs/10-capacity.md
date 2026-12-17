# Many users: CPU and memory

For the administrator of the computer the viewer runs on. Every run (playbook, stats, diff, import, …) is a container
of its own; the job runner starts them from one queue.

## The settings

In `.env` next to `panosphp-viewer`, then `./panosphp-viewer restart`:

| Setting | Default | What it is |
|---|---|---|
| `VIEWER_RUN_PARALLEL` | `2` | runs at the same time (1-16) - for the whole installation, all users |
| `VIEWER_RUN_CPUS` | `2` | CPUs of **one** run (`docker run --cpus`) - not the number of runs |
| `VIEWER_RUN_MEMORY` | `2g` | memory of one run; a run above it is stopped ("out of memory") |
| `VIEWER_RUN_TIMEOUT` | `3600` | seconds a run may take |
| `VIEWER_WEB_WORKERS` | `8` | requests of the browsers at the same time (1-64) |

`./panosphp-viewer status` shows what the job runner really uses, what Docker has, and warns when the runs at the same
time need more CPUs or memory than that.

## How much

The runs at the same time need `VIEWER_RUN_PARALLEL x VIEWER_RUN_CPUS` CPUs and `VIEWER_RUN_PARALLEL x VIEWER_RUN_MEMORY`
memory. Keep about 2 CPUs and 4 GB for the viewer itself (the web part, an opened configuration is a process of its
own). More runs than CPUs make every run slow - they share the CPUs.

| Computer (CPUs / memory for Docker) | Users | Proposal |
|---|---|---|
| 8 / 16 GB | 1-3 | `VIEWER_RUN_PARALLEL=3`, `VIEWER_RUN_CPUS=2`, `VIEWER_RUN_MEMORY=3g` |
| 16 / 32 GB | about 10 | `VIEWER_RUN_PARALLEL=4`, `VIEWER_RUN_CPUS=3`, `VIEWER_RUN_MEMORY=6g`, `VIEWER_WEB_WORKERS=16` |
| 32 / 64 GB | 10 or more, large configurations | `VIEWER_RUN_PARALLEL=8`, `VIEWER_RUN_CPUS=3`, `VIEWER_RUN_MEMORY=6g`, `VIEWER_WEB_WORKERS=24` |

Large configurations: more memory per run rather than more runs (a large Panorama needs 4-8 GB). Many small runs (a
matrix of the release validation): more runs, `VIEWER_RUN_CPUS=1` or `2`.

**Docker Desktop (macOS, Windows):** Docker has only what its VM has - Settings -> Resources (CPUs, memory). The
numbers above are those of the VM, not of the computer.

## Who is next

The queue is fair to the users: a free place goes to the oldest run of the user with the fewest running runs (then of
the project with the fewest). A user who starts many runs at once (e.g. "Generate what is missing" of a matrix) does not
make the others wait behind all of them; a project has at most 20 runs queued or running, more wait ("waiting").
