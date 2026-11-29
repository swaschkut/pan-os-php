# API and Postman

Everything the browser does goes through the JSON API of the viewer, `https://<address of the viewer>/api.php/<route>`.
Scripts can use it as well.

**Postman collection:** [download the collection](download:postman) (Postman Collection v2.1, every route of the
API in folders). In Postman: Import → the file. The variable `baseUrl` is already the address of this viewer.

1. Set the variables `user` and `password` of the collection, run `01 Session` → `login`.
2. Then any request: the collection sends the session and the `X-CSRF-Token` by itself and keeps the ids of the answers (`pid` of a new project, `cid` of an uploaded version, `jid` of a run, `fid` of a project file, …) for the next requests.
3. A self-signed certificate (HTTPS of the viewer with its own CA): switch off "SSL certificate verification" in the Postman settings, or add the CA there.

**API token instead of a login** (scripts, CI): on the page of the project, card "API tokens" (shown once), or the
request `03 Projects` → `API tokens: create`. Put it into the variable `token` - then every request is sent with
`Authorization: Bearer <token>` instead of the session. A token belongs to one project, has the role `read` or
`write`, expires, and can not use your own API keys, LDAP queries, requests or the administration.

Errors come as `{"error": "…"}` with the HTTP status (400 input, 401 login needed, 403 permission, 404 unknown or no
access, 409, 413, 429).
