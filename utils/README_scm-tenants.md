# Strata Cloud Manager (SCM): several tenants (TSGs)

In a multi-tenant hierarchy each tenant has a TSG id of its own (tenant service group), e.g.

```
Customer            TSG 1000000001
└── Internet        TSG 1000000002
    ├── Dev         TSG 1000000003
    ├── PAT         TSG 1000000004
    └── Production  TSG 1000000005
```

Every tenant has its own configuration. A **service account of a parent tenant** is inherited by all tenants below
it: with it, an access token can be requested for each child TSG (one token per TSG). pan-os-php uses this:

* `type=scm-tenants` lists the TSGs below a TSG
* `in=scm-api://<TSG>` (and every SCM command with it, e.g. `type=scm-export`) uses the service account of a parent
  tenant when the key store has none for that TSG

## Store the service account once

```bash
pan-os-php type=key-manager add=scm-service-account file=service-account.csv
```

The account is stored for the TSG it was created in (the TSG in its client id, e.g. the "Customer" TSG). Nothing has to
be stored for the child tenants.

## List the tenants

```bash
pan-os-php type=scm-tenants in=scm-api://<TSG>
pan-os-php type=scm-tenants in=scm-api://<TSG> json-out=tenants.json csv-out=tenants.csv
```

```
 tenant hierarchy of TSG 1000000001: 5 tenant(s)

 TSG id         parent         name
 1000000001                    Customer
 1000000002     1000000001       Internet
 1000000003     1000000002         Dev
 1000000004     1000000002         PAT
 1000000005     1000000002         Production
```

| Argument | Meaning |
|---|---|
| `in=scm-api://<TSG>` | the TSG at the top of the list (the TSG of the service account or any TSG below it) |
| `json-out=` | the list as JSON: `id`, `name`, `parent_id`, `level` (0 = the TSG of `in=`) |
| `csv-out=` | the same as CSV |
| `shadow-json` | the output as JSON (`tenants`) |

### What happens

1. The service account of the TSG is taken from the key store (`tsg_id<TSG>`), or that of a parent tenant (below).
2. An access token is requested for the TSG (`auth.apps.paloaltonetworks.com`, scope `tsg_id:<TSG>`).
3. `POST /tenancy/v1/tenant_service_groups/<TSG>/operations/list_children?hierarchy=true&include_self=true`
   (`api.sase.paloaltonetworks.com`) returns the tree of the tenants below the TSG; it is printed with indentation.

Only read: nothing is changed in any tenant.

## A child tenant with the service account of the parent

```bash
pan-os-php type=scm-export in=scm-api://<TSG of Dev> area=config outdir=export
pan-os-php type=rule in=scm-api://<TSG of PAT> location=any actions=display
```

When the key store has no service account for that TSG, pan-os-php does this before it asks for one:

1. For each SCM service account in the key store (`tsg_id<TSG>`): sign in for **its own** TSG and list the tenants
   below it (`list_children`).
2. The first service account whose tenants contain the TSG is used: a token for the TSG is requested with it.
   The output says so: `TSG …: no service account of its own in the key store - the one of TSG … is used (a parent
   tenant: its service accounts are inherited)`.
3. Nothing is added to the key store. The client secret is never printed.

A service account stored for the TSG itself always comes first. A key store entry is found by the exact TSG id
(`tsg_id30` is not used for TSG `300`).

The **Trusted IP List** of a tenant is inherited from its parents as well: the public address of pan-os-php must be
allowed for every tenant that is used.
