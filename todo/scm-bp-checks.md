# SCM: the best practice checks of Strata Cloud Manager as a reference (check logic for the validation)

**Status:** reference files and the update script are in the repository (2026-12-19); using the logic: open.

**Code reference:** `beta` - `lib/resources/scm/scm-bp-checks.json`, `lib/resources/scm/scm-bp-object-model.json.gz`,
`utils/develop/sase/scm/scm_bp_checks.php`, `utils/develop/sase/scm/lib/SCMBestPracticeChecks.php`,
`utils/develop/sase/scm/README_bp_checks.md`, `tests/test_scm_bp_checks.php`.

## What is there

* 177 checks of the vendor (release 2026.R4.3) with their logic as JsonLogic, and the object model (432 object types,
  20 operators) - from the answers of the posture service the pages read. Only the definition: no state of a tenant.
* `unsupported_panos_versions` is a field of every check - empty for all 177.

## Open

1. **Does the posture service accept the token of a service account?** Not measured (the pages send
   `x-auth-iamtoken`). `scm_bp_checks.php in=scm-api://<TSG>` says it; else the saved answers (`checks-file=`).
2. The host per region (default: EU) - no API known that names it.
3. **Evaluate the checks in pan-os-php**: a JsonLogic evaluator, and the mapping of an object of pan-os-php to the
   fields of `objectSchemas` (`var` names, e.g. `flood.tcp_syn.red.alarm_rate`) - against the validation / best
   practice playbooks pan-os-php has. One implementation: viewer and CLI.
4. Compare of two tenants: which checks are excluded, own checks (state of a tenant: an export, not this reference).
5. Update from the config viewer (as the DLP reference), once 1 is known.
