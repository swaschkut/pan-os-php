# MCP server for pan-os-php

**Status:** step 1 built (2026-12-05): MCP endpoint of the config-viewer, read only; step 2 built (2026-12-05): runs; step 3 built (2026-12-05): changes and save; step 4c built (2026-12-05): public PANW data; step 7 (first part) built (2026-12-05): switch "MCP allowed"; step 1a built (2026-12-16): MCP 2026-07-28; step 5 built (2026-12-16): local stdio server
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
| writing to devices through a token (Sven, 2026-12-05) | **separate permissions, one after the other**: first `write` (change the configuration of the device / tenant), then `commit`, then `push` (Panorama / SCM), and the **approval in the viewer** - each one a permission of its own that must be **unlocked explicitly for automation** |
| CSP shares (Sven, 2026-12-05) | per **CSP account id** |
| permission levels (Sven, 2026-12-05) | **two levels**: the user unlocks, a token gets **at most** that |
| approval before a push (Sven, 2026-12-05) | the chain `write` → `commit` → `push` stays; with the flag `approve` the **user approves the diff in the viewer before every push** to a firewall / Panorama / SCM |
| CSP data through a token (Sven, 2026-12-05) | CSP data can also be read with a **user token without project**: `read` and `sync`, possibly filters; **writing comes later** |
| MCP allowed (Sven, 2026-12-05) | project switch "MCP allowed" is **off by default** - also for the existing projects after the update |
| push without approval (Sven, 2026-12-05) | a push without `approve` only when the user unlocks "push without approval" explicitly |
| user token without project (Sven, 2026-12-05) | CSP data and the public PANW data - **no projects** (those keep their project tokens) |
| per key (Sven, 2026-12-05) | the unlocking can optionally be **per key** as well |
| local stdio server (Sven, 2026-12-05; changed 2026-12-16) | **2026-12-16: the viewer embedded** (one implementation: same tools, change list, diff, protocol); before **B**: the worker code of the viewer, separated from the viewer (configuration loaded once, the same tools and answers as the viewer MCP, change list, undo, save as a new file); reports and runs as a `pan-os-php` process as the job runner does (A as addition). Needs `pcntl` / `posix`: Linux, macOS, Docker - not Windows natively |
| PANW data through a token (Sven, 2026-12-05) | the PANW data that are **public without a sign-in** (EoL, release notes, security advisories, firewall compare, …) can **always** be read with a token - no flag |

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
| 1a | MCP **2026-07-28** (stateless revision) next to the legacy versions (dual-era, decided 2026-12-16): a request with `io.modelcontextprotocol/protocolVersion` in `params._meta` is served by the modern revision - `server/discover` (versions, capabilities, `serverInfo`, `instructions`, `ttlMs`, `cacheScope`), `tools/list` (with `ttlMs` 300000 / `cacheScope` `private`: the tools depend on the token), `tools/call`; every result `resultType: "complete"` and `_meta.io.modelcontextprotocol/serverInfo`; `clientCapabilities` required (-32602); an unknown version → `UnsupportedProtocolVersion` -32022 with `supported` / `requested`; `initialize` / `ping` do not exist there (-32601). HTTP (`McpServer::handleHttp`): `MCP-Protocol-Version` = version of `_meta`, `Mcp-Method` = method, `Mcp-Name` = tool name (`=?base64?…?=` decoded) - else 400 `HeaderMismatch` -32020; 400 for -32022, 404 for -32601; a legacy request with header `2026-07-28` but no `_meta` → 400 -32020, an unknown header version → 400 -32022 (JSON-RPC, a modern client recognises it); GET / DELETE 405. Legacy requests unchanged. Not used, so nothing to do: sessions, GET stream, SSE resumability, sampling / roots / logging / elicitation, `subscriptions/listen`, tasks | **done**, `tests/test_config_viewer_mcp.php` (228 checks) |
| 2 | runs (job runner of the viewer, container per run): `list_project_files`, `run_stats` (+ BP JSON), `run_playbook` (file of the project or predefined, `then`), `run_diff` (two versions or two run results, set commands, diff filter), `run_merger_report`, `list_runs`, `get_run` (`wait` up to 60 s), `get_run_file` (parts by bytes, UTF-8 safe), `compare_stats`, `diff_view`; arguments checked by `ViewerApp::jobCreate` as for REST; internal arguments (`x-…`) and sensitive files not shown. Not yet: `rule-compare` (no run type of the viewer), object-merger / rule-merger (they write a result: step 3), the runs with keys (import, egress IP, SCM Prisma Access, PSK list: step 4) | **done**, `tests/test_config_viewer_mcp.php` (71 checks) |
| 3 | changes (role `write` of the token): `change` (type, location, filter, actions - only the actions of the allow list, `ViewerApp::change` as `POST …/change`; the change list of the version in memory is the one of the page), `pending_changes`, `export_changes_playbook` (unsaved / version), `undo_change`, `discard_changes` (the only tool marked destructive), `save_version` (always a new version), `run_object_merger`, `run_rule_merger` (on a copy, arguments checked as for the Merger tab), `save_run_result` (playbook / merger result as a new version, once per run); annotations `readOnlyHint` / `destructiveHint` / `idempotentHint` on every tool | **done**, `tests/test_config_viewer_mcp.php` (92 checks) |
| 4 | live devices with the user's API keys through a token (section "API keys through a token"): `list_keys` (kid, kind, target - never the secret), `run_import` (PAN-OS XML API: candidate / running; SCM: scope of the project) → new version; later live data (`system-log`, `traffic-log`, `session-browser`, …) read only. Built: the user unlocks `read` in general (`users.token_key_perms`, `PUT keys/token-access`) and per key (`user_keys.token_perms`, NULL = general, `PUT keys/<kid>`), the token gets at most that when it is made (`tokens.key_perms`, optionally `tokens.key_kids`); `ViewerApp::tokenKeyCheck` on every use (REST and MCP import) and again by the runner when the run starts (`x-import-token`: token deleted / expired / taken back → no import); UI Account (My API keys) and project page (token form, column in the token list). Not with a token still: egress IP, SCM Prisma Access, PSK list, LDAP, App-ID; live data | **done** (import), `tests/test_config_viewer_mcp.php` (134 checks) |
| 4a | writing to devices through a token: the permissions `write`, `commit`, `push`, `approve` (section "Writing to devices through a token"), each unlocked for automation on its own. Built (decided 2026-12-05: the changes of a version through the XML API, PAN-OS first, set commands for the customer): key permissions `read` → `write` → `commit` → `push` → `push-unapproved` (a chain, checked by `permArg`; user in general / per key, token at most that); run types `device-write` (mode `dry-run`: candidate downloaded, the change list of the version as a playbook on the copy → `set-commands.txt`, `out.xml`; mode `apply`: the playbook live on the candidate - pan-os-php API mode - only after a done dry run of the same version, key and user ≤ 30 min), `device-commit` (type=config-commit), `device-push` (type=config-commit `push=` - new: Panorama commit-all per device group, `PanAPIConnector::commitAllDeviceGroup`); one device run per key at a time; approval: a commit / push of a token without `push-unapproved` waits in the new run state `approval` (commit: first running vs. candidate as set commands; push: at once, with the diff of the last commit run of the key), `GET approvals` and `POST …/runs/<jid>/approval` (the user in the viewer, never a token; 24 h, then expired); the runner checks token and permissions again when a run starts; MCP `device_dry_run`, `device_apply`, `device_commit`, `device_push` (destructive except the dry run); UI: Account (levels, card "Waiting for your approval"), token form (level). pan-os-php: a prompt for credentials at the end of the input (not interactive, e.g. device not reachable) ended in an endless loop - now an error. UI for a person: project page, card "Write to a device" (dry run, write into the candidate - only with a dry run of the last 30 minutes -, commit, push; one run per device at a time, also while one waits for approval; runs on devices with set commands, Approve / Refuse). Open: SCM (scm-changes / scm-apply), push of templates / template stacks | **done** (PAN-OS), `tests/test_config_viewer_mcp.php` (209 checks; no real device - runs against 127.0.0.1 fail at the device) |
| 4b | CSP data: sharing between users per CSP account id (section "CSP data shared") and MCP tools for it. Built: table `csp_shares` (owner, CSP account id, user or every user, rights `read` / `sync` - sync needs read -, parts `accounts` / `assets` / `members`, members off by default), `GET|POST csp/shares`, `DELETE csp/shares/<id>` (owner only, works at once); `GET csp/accounts` (own + shared), `GET csp/<csp>/<part>` (from the copy of the owner; part accounts only the shared account), `POST csp/<csp>/sync` (sign-in and copy of the owner, run notes `x-panws-by`); user token without project: table `user_tokens` (`csp_perms`, optionally `csp_ids`), `GET|POST user-tokens`, `DELETE user-tokens/<tid>`, same format `pvt_…`, reaches only `mcp`, `csp`, `panw-data`, `docs` (never a project, never an API key; a project token gets no CSP data); MCP with a user token: `list_csp_accounts`, `query_support`, `sync_support` + the public PANW tools; UI: PANW data, support portal, card "Shared CSP accounts"; Account, "API tokens without project". Writing to the portal later | **done**, `tests/test_config_viewer_mcp.php` (172 checks) |
| 4c | PANW data without sign-in for every token: `list_panw_sources` (the sources with a local copy - never a live source with key / sign-in: Threat Vault, support portal), `query_panw_data` (filters of the source checked, paged, at most 200 rows) - `ViewerApp::panwList` / `panwTable` as `GET panw-data[/<source>]`; read only, no flag | **done**, `tests/test_config_viewer_mcp.php` (100 checks) |
| 5 | local stdio server `utils/pan-os-php-mcp.php` (decided 2026-12-16, instead of B: **the viewer embedded** - one implementation): the client starts it (stdio); on start a session folder next to the file (`<name>.mcp/<time>-<pid>/`) with a private viewer - one local user, one project, the file as its first version (`ViewerApp::configAddFile`, command line only, a copy), an API token of role `read` (`write` with `write=yes`), MCP on - and the service / runner of the viewer as child processes; the tools are those of `ViewerMcp` + `export_version` (a version as XML into `exports/`); the differences to the original: `run_diff` (original → saved version, set commands); protocol of everything: `mcp.log` (start, every message with complete request and answer, stop); end of input / SIGTERM / SIGINT stops service, runner, worker and runs (`McpServer::runStdio` waits with `stream_select`: PHP repeats a blocking `fgets` after a signal). Decided 2026-12-16: one configuration per start, no anonymisation, the protocol for everything. Not yet: `api://` / `scm-api://` input, API keys, writing to devices | **done**, `tests/test_mcp_local.php` (17 checks), `utils/README_pan-os-php-mcp.md` |
| 6 | resources (help pages `docs/*.md`, filter syntax) and prompts (cleanup review, unused objects, BP gaps, merger candidates) | open |
| 7 | project switch "MCP allowed": `projects.mcp` (off by default, also for the existing projects), `PUT projects/<pid>/mcp` (owner only - a token never), switch in the card API tokens of the project page; `McpServer::$beforeCall` checks it before every tool with a project (on every call: off works at once); `list_projects` shows it; the public PANW data have no project and stay allowed | **done**, `tests/test_config_viewer_mcp.php` (110 checks) |
| 7b | "anonymised version only" (`type=config-anonymize`, mapping stays in the project) | open |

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
- Writing only through the safety steps of the viewer (live compare, dry run) and the permissions of the next section.
- Audit log: every use of a key through a token with token id, kid, target, read / write.

## Writing to devices through a token (decided 2026-12-05)

Sven: "first the write flag, then push separately, commit separately, approval in the viewer; all of it with a
permission of its own, unlocked for automation".

| Permission | Allows (through a token) | Without it |
|---|---|---|
| `write` | change the configuration of a firewall / Panorama (candidate, XML API) or of an SCM tenant (API) with the user's key - always after a dry run / live compare of the viewer | read only (import, live data) |
| `commit` | commit the candidate of a firewall / Panorama (SCM: the commit of the changed folders) | the change stays in the candidate; a person commits |
| `push` | push from Panorama to device groups / templates (SCM: push to the devices / Prisma Access) | a person pushes |
| `approve` | before **every push** to a firewall / Panorama / SCM the **user approves the diff in the viewer** (the diff of the push: running vs. candidate / the SCM change set); the push of the token waits for it and fails when it is refused or expires | - |

- Each permission is unlocked on its own and explicitly **for automation** (API tokens); none follows from another, and
  each needs the one before it in the chain `write` → `commit` → `push` (confirmed 2026-12-05).
- `approve` (decided 2026-12-05): with this flag a push is never done without a person - the user of the token sees the
  diff in the viewer and approves or refuses it. Open: the flag is a requirement set by the user (on: every push of the
  token needs the approval) - or should a push without the flag be impossible altogether (push only with approval)?
  Decided 2026-12-05: `push` without `approve` only when the user unlocks "push without approval" explicitly.
- Default: everything off. Unlocked by the user (in general, Account) and given to a token when it is made (at most what
  the user unlocked) - two levels, decided 2026-12-05; turning a permission off at the user stops it at once for
  every token.
- Every step is its own tool call and its own line in the audit log (token id, kid, target, permission, result).

## CSP data shared (Sven, 2026-12-05)

Today the copy of the support portal (`type=panw-data` support portal, `PanwSupportStore`) is per user and CSP account,
encrypted in the viewer (`<data>/support-portal/<user id>/`); every user syncs for himself with his own sign-in.

Requirements:

1. The CSP data of a user can be **shared by that user with other users in general**: access (read the copy: accounts,
   assets, licences, …), sync (start a sync of the shared CSP account with the sign-in of the owner of the copy), …
2. This must be **visible in MCP** as well (own and shared CSP data).

Decided (2026-12-05): a share is **per CSP account id**.

Proposal (to decide):

- A share = owner user + **CSP account id** + user (or every user of the installation) +
  rights `read` / `sync`; made and removed by the owner (Account → PANW data → support portal), listed for the user
  it is shared with ("shared by <owner>"). No sharing of the sign-in itself - a sync runs with the session of the owner.
- MCP: the PANW data that are public without a sign-in are **always** readable with a token (decided 2026-12-05, step
  4c). The CSP data need a sign-in: through a token only the CSP accounts of its user (own or shared with him).
  Decided 2026-12-05: a **user token without project** (new kind of token: bound to the user, not to a project) reads
  them - rights `read` and `sync`, possibly filters (which CSP accounts / parts the token sees); **writing later**
  (e.g. register a firewall, licences). Tools: `list_csp_accounts` (own
  + shared, with owner and rights), `query_support` (assets, licences, … of the copy: the filters of
  `GET panw-data/support-<part>`), `sync_support` (right `sync`).
- Audit log: who read / synced which shared CSP account.

## Open decisions

- ~~Step 4: commit / push directly or approval by a person?~~ Decided 2026-12-05: separate permissions `write`,
  `commit`, `push`, `approve`, each unlocked for automation (section "Writing to devices through a token").
- ~~Step 4: the two levels of the permissions?~~ Decided 2026-12-05: user unlocks, token gets at most that; optionally
  per key as well.
- ~~Step 4a: push without the flag `approve`?~~ Decided 2026-12-05: only when the user unlocks "push without approval".
- ~~Step 4b: CSP shares per CSP account or all accounts?~~ Decided 2026-12-05: per CSP account id; rights `read` /
  `sync`, possibly filters, writing later.
- ~~Step 4b: how a token reaches the installation-wide PANW data?~~ Decided 2026-12-05: the public PANW data (no
  sign-in) always; the CSP data with a user token without project.
- ~~Step 4b: what may the user token without project?~~ Decided 2026-12-05: CSP data and public PANW data, no projects.
- ~~Step 5: `shadow-json` or the worker code of the viewer?~~ Decided 2026-12-05: B, the worker code (see Decisions).
- ~~Step 7: on by default for new projects or off?~~ Decided 2026-12-05: off, also for the existing projects after the
  update (a token of a project without the switch gets "MCP is off for this project").

## Use with Claude Code

```
claude mcp add --transport http pan-os-php https://<viewer>/api.php/mcp --header "Authorization: Bearer pvt_…"
```
