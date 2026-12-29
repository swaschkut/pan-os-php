# Users and projects

**Account** shows one section at a time; the sections are in the bar on the left (*My account*, *Installation*, for
administrators *Administration*). Commits / pushes of API tokens that wait for your approval stay above every section.

## Users

Administrators manage users under **Account → Users (admin)**: name, password, and whether the user is an
administrator, and **New password** for a user who forgot it (shown once). Not on the command line: there, only
`./panosphp-viewer user list`, and `user add <name> admin` for the very first administrator.

**Admin** in the list of users makes an existing user an administrator or takes the role back (at once, also for a
user who is logged in; in the audit log). Not for oneself - another administrator does it - and never for the last
administrator. The column **Update** allows a user the update of the viewer (Account, Version); the column **PANW data** the update
of the data of PANW data (Update all, update / upload / back to the image per source) - two permissions of their own,
neither makes the user an administrator.

An administrator manages users, the licence and plug-ins. What a user sees in a project is set in the project.

## Projects

A project holds configuration versions, project files (playbooks, BP JSON, configurations of other vendors), runs and
its members. Who creates a project is its **owner**.

| Permission | May |
|---|---|
| read | open versions, look at objects, download |
| write | also change, save, upload, start runs |
| owner | also members, API tokens of everybody, audit log of the project, rename, delete |

**Rename:** the owner, button **Rename** next to the name of the project.

Under **Members** the owner chooses the user from the list of the users of the viewer (a member already in the project
shows its permission - choose it to change the permission). Under **Members** the owner can limit a member to some object types (e.g. address, service) and to some locations
(device groups, templates, vsys). Such a member can not download or upload whole versions and can not start runs.

## Versions

Every upload, every save and every run result that is taken over makes a new **version** - nothing is overwritten.
Changes in the viewer are kept automatically (autosave) until they are saved or discarded.

**XML** next to a version opens its XML in a new tab: text with a search, and **Tree** - the first 10 levels open and
close ("open to level" 1 - 10), as a result file of a run. It counts as a download (audit log); not for a member
limited to types or locations.
