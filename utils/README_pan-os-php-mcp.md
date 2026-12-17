# Local MCP server (stdio)

`utils/pan-os-php-mcp.php` lets an AI assistant (Claude Code, Claude Desktop, any MCP client, also one with a local
model) work with **one PAN-OS / Panorama / SCM configuration file** on your own computer: find objects with the
pan-os-php filter language, see where they are used, run reports, change the configuration and get the differences to
the original as set commands. The client starts the server itself; there is no web server, no port and no login.

It is the config viewer without its web server: the same tools (`lib/ViewerMcp.php`), the same worker that keeps the
configuration in memory, the same change list, runs and diff. Background and decisions: `todo/mcp-server.md`, step 5.

| | |
|---|---|
| Start | by the MCP client: `php utils/pan-os-php-mcp.php in=<config.xml> [write=yes] [workdir=<folder>]` |
| Transport | stdio: one JSON-RPC message per line on stdin / stdout; protocol versions 2026-07-28 and 2025-11-25 … 2024-11-05 |
| Default | read only |
| Needs | PHP with `pdo_sqlite`, `pcntl`, `posix` (macOS, Linux, Docker - not Windows natively) |

## Set up

### Claude Code

```bash
claude mcp add pan-os-php -- php /path/to/pan-os-php/utils/pan-os-php-mcp.php in=/path/to/config.xml
```

With changes allowed:

```bash
claude mcp add pan-os-php-write -- php /path/to/pan-os-php/utils/pan-os-php-mcp.php in=/path/to/config.xml write=yes
```

### Claude Desktop

`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "pan-os-php": {
      "command": "php",
      "args": ["/path/to/pan-os-php/utils/pan-os-php-mcp.php", "in=/path/to/config.xml"]
    }
  }
}
```

### Docker

The client starts the container with `-i` (stdin open), the folder of the configuration mounted:

```bash
docker run -i --rm -v /path/to/folder:/share <pan-os-php image> php /tools/pan-os-php/utils/pan-os-php-mcp.php in=/share/config.xml
```

The session folder is then made in the mounted folder, next to the configuration.

## Arguments

| Argument | Meaning |
|---|---|
| `in=` | the configuration (XML file). It is copied; the file itself is never changed |
| `write=yes` | the client may change the configuration in memory and save new versions (default: read only) |
| `workdir=` | folder for the session folders (default: `<folder of in>/<name>.mcp`) |
| `help` | the arguments |

## What happens

1. **Start.** A session folder is made: `<folder of in>/<name>.mcp/<YYYYmmdd-HHMMSS>-<pid>/`. In it a private config
   viewer: one local user, one project, the file as its first version, an API token of the role `read` (or `write`),
   MCP allowed for the project. The service of the viewer and its runner start as child processes.
2. **Requests.** Every line on stdin is a JSON-RPC message. The tools are the tools of the viewer (`list_configs`,
   `list_locations`, `describe_type`, `query_objects`, `get_object`, `where_used`, `run_stats`, `run_playbook`,
   `run_diff`, `change`, `pending_changes`, `undo_change`, `save_version`, …) plus `export_version`. The first
   request that reads the configuration loads it into memory once; later requests use it from there.
3. **Changes** (`write=yes`). `change` runs pan-os-php actions on the configuration in memory (only the actions of the
   allow list of the viewer); each change is one entry of the change list (`pending_changes`, `undo_change`).
   `save_version` makes a new version - the original version and the file stay as they are.
4. **Differences to the original.** `run_diff` with `config` = the original version and `other` = the saved one
   (`setcommands`: the set commands from the original to the changed configuration); the result with `get_run` /
   `get_run_file`, by object with `diff_view`.
5. **As a file.** `export_version` writes a version as XML into `exports/` of the session folder.
6. **End.** When the client closes stdin (or sends SIGTERM / SIGINT), the service, the runner, the worker and running
   runs are stopped. The session folder is kept.

## The session folder - protocol of everything

| File / folder | Content |
|---|---|
| `mcp.log` | one JSON object per line: `start` (file, write, pan-os-php version), every message of the client with the **complete request and the complete answer** (up to 1 MB each, then cut and marked) and its duration, `stop` (end of input, signal) |
| `viewer/` | the data of the private viewer: the versions, the runs with their `run.log` and result files |
| `exports/` | versions written by `export_version` |
| `service.log`, `jobs.log`, `php-errors.log` | output of the service / runner of the viewer, PHP errors |

The folder holds the configuration and everything made from it. It is not deleted - delete it when it is no longer
needed.

## Data

The server and the file are local. Where the **model** runs decides where the data go: with Claude (Claude Code,
Claude Desktop) every answer of a tool - object names, addresses, rules - goes to the provider of the model; with a
local model nothing leaves the computer.

## Limits

* One configuration file per start (no `api://` / `scm-api://` device yet, no API keys).
* No writing to a device: for that use the config viewer (`write` → `commit` → `push` with approval).
* Saving a version writes the configuration the way pan-os-php writes it; the diff to the original can therefore show
  a few lines more than the change itself (e.g. default security rules written in full).
