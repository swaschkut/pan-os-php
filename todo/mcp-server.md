# MCP server for pan-os-php

**Status:** step 1 built (2026-12-05): MCP endpoint of the config-viewer, read only
**Code reference:** `alpha` – `lib/misc-classes/McpServer.php` (protocol), `utils/develop/config-viewer/lib/ViewerMcp.php`
(tools), `utils/develop/config-viewer/api.php` (`POST mcp`), `tests/test_config_viewer_mcp.php`
**Related:** [config-viewer-api.md](config-viewer-api.md) (tokens, grants, allow list, audit, container per run),
[json-object-model.md](json-object-model.md) (`scm-v1` items), [config-viewer-device-access.md](config-viewer-device-access.md)

## Goal

An AI assistant (Claude, any MCP client) reads and changes PAN-OS / Panorama / SCM configurations through pan-os-php:
find objects with the pan-os-php filter language, see where they are used, run reports, propose and save changes -
with the same permissions, allow list and audit log as a person in the config-viewer.

## Decisions (2026-12-05)

| Question | Decision |
|---|---|
| protocol layer | **own JSON-RPC layer** (`McpServer`, no Composer dependency; pan-os-php has none today) – not the SDK `mcp/sdk` |
| where | **config-viewer** (Streamable HTTP, `POST api.php/mcp`) **and local per stdio** (one user, local files) – one protocol class for both |
| changes | the MCP client **may save** (new version), not only propose |
| devices | **live devices must be supported** (firewall / Panorama / SCM) |

Principles:

- The MCP tools are a thin layer: every tool calls the ViewerApp method of the REST route (one implementation). No
  pan-os-php logic in `ViewerMcp`.
- Config-viewer: API token only (`Authorization: Bearer`, bound to user + project + role); a browser session is not
  accepted. Grants, allow list per action (`action-classes.json`) and the audit log apply unchanged.
- Few generic tools (type / filter / action as arguments) instead of one tool per action: 108 types × their actions
  would not fit into the context of a model. `describe_type` gives the details of one type.
- Answers are paged with a small default (50, at most 500): an answer must fit into the context of a model.
- Configuration content goes to the provider of the model. See open point "anonymised only".

## Steps

| # | Step | State |
|---|---|---|
| 1 | protocol class `McpServer` (initialize, ping, tools/list, tools/call, notifications, argument check against the schema, tool errors vs. protocol errors, stdio loop); config-viewer `POST api.php/mcp` (token only, Origin check, GET 405, `MCP-Protocol-Version`, notification 202, audit `action` = `tools/call <tool>` + arguments); read only tools `list_projects`, `list_configs`, `list_locations`, `list_types`, `describe_type`, `query_objects` (filter, paging, `display-v0` / `scm-v1`, `computed`), `get_object`, `where_used` | **done**, `tests/test_config_viewer_mcp.php` (50 checks) |
| 2 | runs: `run_stats` (+ BP JSON of the project), `run_playbook`, reports (`merger-possible-report`, `rule-compare`), `get_run`, `get_run_file` (text / JSON result files, size limited) – the job runner of the viewer (container per run) | open |
| 3 | changes: `change` (type, location, filter, actions – only actions of the allow list, as `POST …/change`), `pending_changes` (status + change list as playbook), `undo`, `discard`, `save_version` (role `write` of the token); MCP annotations `destructiveHint` / `idempotentHint` | open |
| 4 | live devices: import of a version from a firewall / Panorama / SCM (read only import of the viewer, personal API key of the user – not of the token), later live data (`system-log`, `traffic-log`, `session-browser`, …) read only; writing to a device (commit / push / SCM apply) only with the safety checks of the viewer (live compare, dry run, approval) | open, decisions below |
| 5 | local stdio server `utils/pan-os-php-mcp.php`: the same `McpServer`, tools on a local file (`in=`), and devices with the key store `~/.panconfkeystore`; runs `pan-os-php` per call as a process (`UTIL` ends with `exit()`), `shadow-json` output; read only unless started with an explicit write switch | open |
| 6 | resources (help pages `docs/*.md`, filter syntax) and prompts (cleanup review, unused objects, BP gaps, merger candidates) | open |
| 7 | project switch "MCP allowed" and "anonymised version only" (`type=config-anonymize`, mapping stays in the project) | open |

## Open decisions

- Step 4: may an MCP client trigger a commit / push to a device or an SCM apply at all, or does that stay a step of a
  person in the browser (approval)? Proposal: the MCP client prepares (version + change set + dry run), a person
  approves in the viewer.
- Step 4: which API key: the token gets no access to the personal keys today (`keys` refused with a token). Proposal:
  a token flag "may use my device keys for import", set by the user when the token is made.
- Step 5: output of the local server - `shadow-json` of every type (quality differs per type) or the viewer worker
  code (`ViewerAppWorker`) without the viewer?
- Step 7: on by default for new projects or off?

## Use with Claude Code

```
claude mcp add --transport http pan-os-php https://<viewer>/api.php/mcp --header "Authorization: Bearer pvt_…"
```
