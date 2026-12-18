# Prisma Access compare report

| | left | right |
|---|---|---|
| TSG | 1060338418 | 1200668663 |
| export created | 2026-12-18T20:15:14+01:00 | 2026-12-18T20:20:01+01:00 |
| areas | dlp | dlp |
| directory | `export/1060338418/20261218-201440` | `export/1200668663/20261218-201926` |

Generated 2026-12-18T19:21:26+00:00 by scm_pa_compare.php. Secrets are compared but shown as `***`. Ignored everywhere: id, folder, snippet, device, overridden, override_id, override_loc, override_type.

## Summary

| area | endpoints | with differences | equal | only left | only right | changed | order changed |
|---|---|---|---|---|---|---|---|
| dlp | 21 | 9 | 99 | 3 | 52 | 5 | 0 |

Hierarchy differences: 0 · not comparable: 0

## dlp

### data-patterns

left 1 · right 0 · equal 0 · only left 1 · only right 0 · changed 0

- **Only in left:** `GCX_PAB`

### data-patterns-predefined

left 0 · right 42 · equal 0 · only left 0 · only right 42 · changed 0

- **Only in right:** `Bank - American Bankers Association Routing Number - ABA`, `Secret Key - Google Cloud Secret Access Key`, `Secret Key - RSA Private Key`, `Database Connection String`, `Driver License - Sweden`, `Passport - Spain`, `Passport - US`, `Passport Number - Malaysia`, `Tax File Number - Australia`, `Business Number - Australia`, `Company Number - Australia`, `Tax Id - Australia`, `Tax Id - Austria`, `Tax Id - US - TIN`, `National Id - UK National Insurance Number - NINO`, `National Id - Sweden - Personal Identity Number`, `National Id - Japan Residence Card Number`, `National Id - Canada - Social Insurance Number - SIN`, `National Id - Colombia National ID`, `EHIC - Malta`, `Healthcare ID - Canada`, `Names - US`, `Date of Birth`, `Medical - Drug`, `Bank - Australia`, `Bank - Germany`, `Bank - France`, `Bank - UK`, `Bank - Ireland`, `Person Name - English`, `Passport Number - South Africa`, `Passport Number - Japan`, `Phone Number - India`, `Universal Account Number - India`, `National ID - Israel`, `National ID - India`, `Bank Account Number - United States`, `ID Card - India - Cheque Leaf`, `ID Card - USA - Driving License`, `ID Card - USA - Credit Card`, `Health ID - Australia`, `Archive Scan Threshold Exceeded`

### data-profiles

left 1 · right 0 · equal 0 · only left 1 · only right 0 · changed 0

- **Only in left:** `GCX_PAB`

### data-profiles-predefined

left 0 · right 4 · equal 0 · only left 0 · only right 4 · changed 0

- **Only in right:** `Financial Information`, `Legal`, `PII Basic Block All Data`, `SOX`

### data-filtering-profiles

left 1 · right 0 · equal 0 · only left 1 · only right 0 · changed 0

- **Only in left:** `GCX_PAB`

### data-filtering-profiles-predefined

left 0 · right 1 · equal 0 · only left 0 · only right 1 · changed 0

- **Only in right:** `Default PAB Data Profile`

### ocr-settings

left 4 · right 7 · equal 0 · only left 0 · only right 3 · changed 4

- **Only in right:** `airs`, `email-dlp`, `prisma-saas`

| entry | field | type | left | right |
|---|---|---|---|---|
| endpoint-dlp | `audit_metadata.created_at` | changed | 1781027301662 | 1796808967122 |
| endpoint-dlp | `audit_metadata.created_by` | changed | – | LOKI |
| endpoint-dlp | `audit_metadata.updated_at` | changed | 1781027301662 | 1796808967122 |
| endpoint-dlp | `audit_metadata.updated_by` | changed | – | LOKI |
| endpoint-dlp | `ocr_enablement` | changed | DISABLED | ENABLED |
| endpoint-dlp | `ocr_enablement_banner` | changed | true | – |
| ngfw | `audit_metadata.created_at` | changed | 1781027301634 | 1796808967037 |
| ngfw | `audit_metadata.created_by` | changed | – | LOKI |
| ngfw | `audit_metadata.updated_at` | changed | 1781027301634 | 1796808967037 |
| ngfw | `audit_metadata.updated_by` | changed | – | LOKI |
| ngfw | `ocr_enablement` | changed | DISABLED | ENABLED |
| ngfw | `ocr_enablement_banner` | changed | true | – |
| prisma-access | `audit_metadata.created_at` | changed | 1781027301563 | 1796808967057 |
| prisma-access | `audit_metadata.created_by` | changed | – | LOKI |
| prisma-access | `audit_metadata.updated_at` | changed | 1781027301564 | 1796808967057 |
| prisma-access | `audit_metadata.updated_by` | changed | – | LOKI |
| prisma-access | `ocr_enablement` | changed | DISABLED | ENABLED |
| prisma-access | `ocr_enablement_banner` | changed | true | – |
| prisma-access-browser | `audit_metadata.created_at` | changed | 1770901659317 | 1797529953643 |
| prisma-access-browser | `audit_metadata.updated_at` | changed | 1770901659319 | 1797529953643 |

### euc-templates

left 0 · right 2 · equal 0 · only left 0 · only right 2 · changed 0

- **Only in right:** `#0`, `#1`

### channels

left 1 · right 1 · equal 0 · only left 0 · only right 0 · changed 1


| entry | field | type | left | right |
|---|---|---|---|---|
| _ | `ngfw` | changed | true | false |
| _ | `saas` | changed | false | true |

## Not checked

No API returns these parts to a service account: they are not in the exports and **not part of this compare** - check them in the web UI of both tenants.

- **dlp**: alert settings, syslog / data transfer, API tokens
- **dlp**: Email DLP policies
- **dlp**: the content of EDM data sets

## Warnings

- dlp/euc-templates: entry 0 without key field(s) name - compared by position
- dlp/euc-templates: entry 1 without key field(s) name - compared by position

Equal endpoints: 12 (listed in diff.json → equal_endpoints).
