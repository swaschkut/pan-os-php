# scm_bp_checks.php - the best practice checks of Strata Cloud Manager as a reference

Strata Cloud Manager checks the configuration against best practice checks (its posture service, internally "spiffy").
The list of the checks **with their logic** and the object model the checks see can be read; pan-os-php keeps both in
the repository, for its own validation of best practices.

| File | Content |
|---|---|
| `lib/resources/scm/scm-bp-checks.json` | the checks of the vendor: `id`, `name` / `title`, `description`, `rationale`, `impact`, `doc_type` (severity: Critical / High / Warning / Informational), `object_type`, `fields_affected`, `sub_feature`, `complexity`, `effort`, control categories - and `logic_expression`, the check itself as JsonLogic (`var`, `if`, `==`, `!=`, `and`, `or`, `len`, ...) |
| `lib/resources/scm/scm-bp-object-model.json.gz` | `objectSchemas` (per object type its fields: type, optional, enum values), `objectTypes` (display name → schema), `operators` (name → JsonLogic code), `dataTypes` (operators per type) |

Both files start with `source` (`host`, `scm_release`, `updated`).

## Update

From a tenant, with the service account (read-only):

    php utils/develop/sase/scm/scm_bp_checks.php in=scm-api://<TSG> scm-release=<Cloud Management Version> [bp-host=<host of the region>]

From the answers saved with the browser - when the API refuses the service account (developer tools, Network, the
requests `bp/metadata` with `location=All` and `customcheckcontent`; or a HAR file of the page):

    php utils/develop/sase/scm/scm_bp_checks.php checks-file=<metadata.json | page.har> [model-file=<customcheckcontent.json>] scm-release=<release>

`outdir=<folder>` writes somewhere else than `lib/resources/scm`.

The requests (seen in the pages 2026-12-19; the host is per region, default the EU one):

    GET https://api-prod.eu.secure-policy.cloudmgmt.paloaltonetworks.com/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=All
    GET https://api-prod.eu.secure-policy.cloudmgmt.paloaltonetworks.com/spiffy/v5/customcheckcontent?manager=cloud
    headers: x-auth-iamtoken: <token>, x-source-app: buckbeak

## What is not stored

The answer of a tenant also holds its state. None of it goes into the files (`SCMBestPracticeChecks`):

* whether a check is excluded (`user_excluded`) or failed (`verdict`) there, its `action`, the objects it is limited to
  (`object_config_*`), the incident settings
* every check the tenant defined itself (`defined_by` other than `pre-defined` / empty)
* a field of a check that is not known (`CHECK_FIELDS`): named in the output, not stored
* if an identifier of the tenant (TSG id), a field with a tenant id or an e-mail address that is no example is still in
  what would be stored: nothing is written
