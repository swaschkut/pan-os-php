# MCP server for pan-os-php

**Status:** step 1 built (2026-12-05): MCP endpoint of the config-viewer, read only; step 2 built (2026-12-05): runs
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
| API keys of the user (Sven, 2026-12-05) | the user's own API keys (key store of the viewer: PAN-OS XML API key, SCM token) can be used through an API token - only when the **user allows it in general by a flag**; a token may start a **configuration import** with such a key (PAN-OS XML API and SCM); **writing** with the key through a token needs a **flag of its own** |
| CSP data (Sven, 2026-12-05) | the CSP data (copy of the support portal per user and CSP account) can be **shared by its user with other users in general** (access, sync, …); shared data is **visible in MCP** as well |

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
| 2 | runs (job runner of the viewer, container per run): `list_project_files`, `run_stats` (+ BP JSON), `run_playbook` (file of the project or predefined, `then`), `run_diff` (two versions or two run results, set commands, diff filter), `run_merger_report`, `list_runs`, `get_run` (`wait` up to 60 s), `get_run_file` (parts by bytes, UTF-8 safe), `compare_stats`, `diff_view`; arguments checked by `ViewerApp::jobCreate` as for REST; internal arguments (`x-…`) and sensitive files not shown. Not yet: `rule-compare` (no run type of the viewer), object-merger / rule-merger (they write a result: step 3), the runs with keys (import, egress IP, SCM Prisma Access, PSK list: step 4) | **done**, `tests/test_config_viewer_mcp.php` (71 checks) |
| 3 | changes: `change` (type, location, filter, actions – only actions of the allow list, as `POST …/change`), `pending_changes` (status + change list as playbook), `undo`, `discard`, `save_version` (role `write` of the token); MCP annotations `destructiveHint` / `idempotentHint` | open |
| 4 | live devices with the user's API keys through a token (section "API keys through a token"): `list_keys` (kid, kind, target - never the secret), `run_import` (PAN-OS XML API: candidate / running; SCM: scope of the project) → new version; later live data (`system-log`, `traffic-log`, `session-browser`, …) read only; writing to a device (commit / push / SCM apply) only with the write flag and the safety checks of the viewer (live compare, dry run, approval) | open |
| 4b | CSP data: sharing between users (section "CSP data shared") and MCP tools for it | open |
| 5 | local stdio server `utils/pan-os-php-mcp.php`: the same `McpServer`, tools on a local file (`in=`), and devices with the key store `~/.panconfkeystore`; runs `pan-os-php` per call as a process (`UTIL` ends with `exit()`), `shadow-json` output; read only unless started with an explicit write switch | open |
| 6 | resources (help pages `docs/*.md`, filter syntax) and prompts (cleanup review, unused objects, BP gaps, merger candidates) | open |
| 7 | project switch "MCP allowed" and "anonymised version only" (`type=config-anonymize`, mapping stays in the project) | open |

## API keys through a token (Sven, 2026-12-05)

Today a token can not use any API key of its user: `keys` is refused with a token, and `ViewerApp::jobCreate` refuses
`import`, `egress-ip`, `scm-pa`, `psk-list`, `appid`, `ldap` with "not allowed with an API token".

Requirements:

1. The user's own API keys (key store of the viewer: PAN-OS XML API key `panos`, SCM token `scm`) can be used with the
   pan-os-php API key / API token of the user - **only when the user allows it in general by a flag**.
2. A token may be used for a **configuration import with an API key**: PAN-OS XML API key (firewall / Panorama,
   candidate / running) and SCM token (tenant, scope of the project).
3. A **flag of its own** allows **writing** with the API key through a token (commit / push / SCM apply and every other
   run that changes a device).

Proposal (to decide):

- Two levels, the lower one wins:
  - **user** (Account → My API keys): "my API keys may be used by my API tokens": `off` (default) / `read` (import, live
    data) / `write` (also changes on devices). Optionally per key (one key allowed, another not).
  - **token** (when it is made, shown in the list of tokens, can not be raised afterwards): `keys: none | read | write`,
    at most what the user allows; optionally a list of kids.
- Turning the user flag off stops it at once for every token (checked on every call, not copied into the token).
- Everything else stays as for a person: network for runs (administrator), network of the project (owner), allow /
  deny lists of the targets, write permission in the project (role `write` of the token for an import), the key never
  leaves the key store (the run gets it in its own key store, never the token, never the answer, never the audit log).
- Writing (flag `write`) only through the safety steps of the viewer: live compare, dry run, approval - an MCP client
  may prepare and start them; whether a person must approve in the browser is open (below).
- Audit log: every use of a key through a token with token id, kid, target, read / write.

## CSP data shared (Sven, 2026-12-05)

Today the copy of the support portal (`type=panw-data` support portal, `PanwSupportStore`) is per user and CSP account,
encrypted in the viewer (`<data>/support-portal/<user id>/`); every user syncs for himself with his own sign-in.

Requirements:

1. The CSP data of a user can be **shared by that user with other users in general**: access (read the copy: accounts,
   assets, licences, …), sync (start a sync of the shared CSP account with the sign-in of the owner of the copy), …
2. This must be **visible in MCP** as well (own and shared CSP data).

Proposal (to decide):

- A share = owner user + CSP account (or all CSP accounts of the owner) + user (or every user of the installation) +
  rights `read` / `sync`; made and removed by the owner (Account → PANW data → support portal), listed for the user
  it is shared with ("shared by <owner>"). No sharing of the sign-in itself - a sync runs with the session of the owner.
- MCP: the PANW data are installation-wide (project of the installation), a token is bound to one project - either a
  token flag "PANW data / CSP data" or a user token without project for these tools. Tools: `list_csp_accounts` (own
  + shared, with owner and rights), `query_support` (assets, licences, … of the copy: the filters of
  `GET panw-data/support-<part>`), `sync_support` (right `sync`).
- Audit log: who read / synced which shared CSP account.

## Open decisions

- Step 4: may an MCP client trigger a commit / push to a device or an SCM apply directly (with the write flag), or does
  the MCP client prepare (version + change set + dry run) and a person approves in the viewer?
- Step 4: the two levels of the key flags (user / token) and per key as proposed above?
- Step 4b: CSP shares per CSP account or for all accounts of a user; rights beyond `read` / `sync`?
- Step 4b: how a token reaches the installation-wide PANW data (token flag or user token without project)?
- Step 5: output of the local server - `shadow-json` of every type (quality differs per type) or the viewer worker
  code (`ViewerAppWorker`) without the viewer?
- Step 7: on by default for new projects or off?

## Use with Claude Code

```
claude mcp add --transport http pan-os-php https://<viewer>/api.php/mcp --header "Authorization: Bearer pvt_…"
```
