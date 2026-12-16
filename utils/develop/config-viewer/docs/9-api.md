# API and Postman

Everything the browser does goes through the JSON API of the viewer, `https://<address of the viewer>/api.php/<route>`.
Scripts can use it as well.

**Postman collection:** [download the collection](download:postman) (Postman Collection v2.1, every route of the
API in folders). In Postman: Import → the file. The variable `baseUrl` is already the address of this viewer.

## Quick start: login, projects, address objects

The folder `00 Quick start` of the collection does this in four requests - send them one after the other:

1. Collection → tab **Variables**, column **Current value**: `user`, `password`, optional `projectName` (empty = the first project). Save.
2. `1 login` - the session cookie and the CSRF token are kept for all later requests.
3. `2 my projects` - sets `pid` (the project `projectName`, else the first one).
4. `3 versions of the project` - sets `cid` to the newest version.
5. `4 address objects` - the address objects of that version; `location` (any, shared, a device group, a vsys, an SCM folder) and `filter` (pan-os-php filter, e.g. `(name contains web)`) in the Params tab.

The test results of a request show which project / version was taken. Other object types: folder `05 REST per type`,
variable `resource` = `address-groups`, `services`, `tags`, `security-rules`, …

The same without Postman (curl, `-k` for a self-signed certificate):

```
curl -k -c jar -H 'Content-Type: application/json' \
     -d '{"user":"me","password":"…"}' https://<address>/api.php/login
curl -k -b jar https://<address>/api.php/projects
curl -k -b jar https://<address>/api.php/projects/<pid>/configs
curl -k -b jar 'https://<address>/api.php/projects/<pid>/configs/<cid>/addresses?location=any'
```

`login` answers with `csrf`: a request that is not `GET` needs it as header `X-CSRF-Token` (the collection does that by itself).

## When it does not work

- `SSL alert number 80` / `TLSV1_ALERT_INTERNAL_ERROR`: the HTTPS proxy of the viewer has no certificate for this address. Use the name or one of the addresses `./panosphp-viewer status` shows ("HTTPS as well": localhost, 127.0.0.1, the interface addresses - since 2026-11-29; an older installation: run `./panosphp-viewer setup` once), and check the **Current value** of `baseUrl` ([HTTPS and addresses](11-https.md)).
- `self signed certificate` / `unable to verify`: Postman Settings → General → "SSL certificate verification" off (or add the CA of the viewer there).
- 403 `HTTPS required`: `baseUrl` starts with `http://` - use `https://`.
- 401 `login required`: log in again (`1 login`) - the session ended or the viewer was restarted.
- 403 `CSRF token missing or wrong`: log in again - it renews the CSRF token.
- 404 `not found`: wrong route, or a project / version of another user or deleted - run `2 my projects` and `3 versions of the project` again.

## API token instead of a login

For scripts and CI: on the page of the project, card "API tokens" (shown once), or the request `03 Projects` →
`API tokens: create`. Put it into the variable `token` - then every request is sent with `Authorization: Bearer
<token>` instead of the session (no login, no CSRF token). A token belongs to one project, has the role `read` or
`write`, expires, and can not use your own API keys, LDAP queries, requests or the administration. With curl:
`curl -k -H 'Authorization: Bearer pvt_…' https://<address>/api.php/projects/<pid>/configs`.

Errors come as `{"error": "…"}` with the HTTP status (400 input, 401 login needed, 403 permission, 404 unknown or no
access, 409, 413, 429).

## MCP (AI assistants)

The viewer is also an MCP server (Model Context Protocol) for AI assistants such as Claude: `POST
https://<address>/api.php/mcp`, with an API token of the project (a login of the browser is not accepted). MCP is off
for every project until its owner turns it on: project page, card API tokens, "MCP for this project". The
assistant sees the project of the token with the role and grants of the token, and every call is in the audit log.
Protocol versions: the current revision `2026-07-28` (no handshake: version, client capabilities and client in `_meta` of
every request, headers `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`; `server/discover`) and the earlier ones with
`initialize` (`2025-11-25` back to `2024-11-05`) - on the same address, the client chooses.
The tools read projects, versions, locations, types, filters, objects (pan-os-php filter, paged), one object and where
an object is used, and they start runs (stats, playbook, diff, merger report) and read their results. A run never
changes a version. With a token of the role `write` the assistant also changes the version in memory (the
actions the viewer allows - the change list of the page, you see and undo the changes in the browser as well), saves
them as a new version, and runs the object / rule merger. A version is never overwritten. Every token also reads the
public data of the tab PANW data (end of life, release notes, security advisories, hardware) - not the support portal
or Threat Vault, which need your own sign-in / key.

Your API keys of firewalls / Panoramas / SCM tenants (Account, My API keys) can be used by a token only as far as
you allow it there: "API tokens and my keys" in general, and per key in the column API tokens. A token also needs the
permission when it is made (project page, API tokens: "May use my API keys: read", all keys you unlock or one). Then
the assistant lists your keys (`list_keys`: target and what the token may do - never the secret) and imports a
configuration as a new version (`run_import`, role `write`, network on for the project). What you take back works at
once, also for an import that has not started yet.

Writing to a firewall / Panorama (not yet SCM) works the same way, each level with its own permission and each including
the ones before it: read -> write -> commit -> push -> push without approval. `device_dry_run` (read) downloads the
candidate and runs the changes of a version (saved from changes of the viewer) on that copy - the result is
`set-commands.txt`, also for entering the changes by hand. `device_apply` (write) writes the same changes into the
candidate, only after a dry run of the same version and key of the last 30 minutes. `device_commit` (commit) and
`device_push` (push, Panorama: device groups) of a token wait for your approval: Account, card "Waiting for your
approval", with the set commands of running against candidate - approve or refuse, else it expires after 24 hours.
Only when you unlock "commit / push WITHOUT your approval" (and the token has it) they run at once. A person in the
viewer starts these runs with his own key without an approval: project page, tab Configuration versions, card "Write to
a device" (device, version with changes, Dry run, Write into the candidate, Commit, Push with device groups; the runs on
devices with their set commands - and Approve / Refuse for a run of your API token that waits).
REST: `POST projects/<pid>/configs/<cid>/device-write/runs {kid, mode: dry-run | apply, dry_run}`,
`POST projects/<pid>/device-commit/runs {kid}`, `POST projects/<pid>/device-push/runs {kid, devicegroups}`, `GET approvals`,
`POST projects/<pid>/runs/<jid>/approval {decision: approve | refuse}`.
REST: `PUT keys/token-access {perms: ["read"] | []}`, `PUT keys/<kid> {token_perms: ["read"] | [] | null}` (null: the
general setting), `POST projects/<pid>/tokens {…, key_perms: ["read"], key_kids: [<kid>, …]}` (key_kids left out: all
keys you unlock).

CSP data (your copy of the customer support portal, tab PANW data): you share one CSP account with another user or
with every user (PANW data, support portal, card "Shared CSP accounts"): `read` with the parts you choose (accounts,
assets, members - members are people and off by default) and optionally `sync` (a sync of the account with your
sign-in, which is never shared). For MCP and scripts there are API tokens without a project (Account, "API tokens
without project"): they read your CSP data and the ones shared with you (at most the rights of the token: `read`,
`sync`, optionally only some CSP account ids) and the public PANW data - never a project or an API key. The tools of
such a token: `list_csp_accounts`, `query_support`, `sync_support`, `list_panw_sources`, `query_panw_data`.
REST: `GET|POST csp/shares`, `DELETE csp/shares/<id>`, `GET csp/accounts`, `GET csp/<csp>/<part>?q=&serial=&offset=&limit=&owner=`,
`POST csp/<csp>/sync {full, owner}`, `GET|POST user-tokens {label, days, csp_perms, csp_ids}`, `DELETE user-tokens/<tid>`.

With Claude Code:
`claude mcp add --transport http pan-os-php https://<address>/api.php/mcp --header "Authorization: Bearer pvt_…"`.

Without a viewer: `utils/pan-os-php-mcp.php` is the same MCP server for one configuration file on your own computer,
started by the client (stdio, no web server, no token): `claude mcp add pan-os-php -- php …/utils/pan-os-php-mcp.php
in=<config.xml> [write=yes]` - see `utils/README_pan-os-php-mcp.md`.

The content of the configuration goes to the provider of the assistant - use a project with an anonymised version
(`type=config-anonymize`) where that is not allowed.
