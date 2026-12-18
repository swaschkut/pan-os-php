# Sync plan – 1060338418 (left) → 1200668663 (right)

| | |
|---|---|
| mode | **additive** |
| source | TSG 1060338418, export 2026-12-18T20:15:14+01:00 |
| target | TSG 1200668663, export 2026-12-18T20:20:01+01:00 |
| options | allow-delete no, allow-infra no, allow-network no |
| created | 2026-12-18T20:31:38+01:00 |

**8 operations**: 0 to execute, 8 blocked · create 3 · update 5

Nothing is sent by creating this plan. Review it, set `"enabled": false` in `plan.json` for operations you do not want, then run `scm_pa_sync.php apply` (dry-run first).

## Blocked operations

| op | action | area | container | endpoint | name | reason |
|---|---|---|---|---|---|---|
| op-0001 | create | dlp |  | data-patterns | GCX_PAB | Enterprise DLP: plan only - the upload into the target tenant is not built yet (review the request below) |
| op-0002 | create | dlp |  | data-profiles | GCX_PAB | Enterprise DLP: plan only - the upload into the target tenant is not built yet (review the request below) |
| op-0003 | create | dlp |  | data-filtering-profiles | GCX_PAB | Enterprise DLP: plan only - the upload into the target tenant is not built yet (review the request below) |
| op-0004 | update | dlp |  | ocr-settings | endpoint-dlp | read-only / documentation endpoint |
| op-0005 | update | dlp |  | ocr-settings | ngfw | read-only / documentation endpoint |
| op-0006 | update | dlp |  | ocr-settings | prisma-access | read-only / documentation endpoint |
| op-0007 | update | dlp |  | ocr-settings | prisma-access-browser | read-only / documentation endpoint |
| op-0008 | update | dlp |  | channels | _ | read-only / documentation endpoint |

## Operations in execution order

| # | op | action | area | container | endpoint | name | reason | depends on | notes |
|---|---|---|---|---|---|---|---|---|---|
