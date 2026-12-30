# MSSQL_ApplicationRole

**Status.** Declared in the bundled MSSQL schema. The SCCM collector does not
emit this kind.

**What it represents.** A SQL database principal that an application can
activate to use the role's permissions. The bundled schema distinguishes it
from a login, a database user, and ordinary database role membership.

## Why it has a separate kind

A graph that has evidence about these principals can show the permission
scope and how the application acquires that role. The SCCM collector's site
database output is built from site relationships. Those relationships supply
no evidence about which application roles exist or who can activate them.

## Alternatives

- **Treat it as a database user.** That would imply the wrong way of acquiring
  the database identity.
- **Infer application roles from the fact that a site database exists.** The
  site topology supplies no application role inventory or activation evidence.

**What to verify.** If another producer supplies an application role, check
the owning database, source of the role record, and evidence for any path into
it. [Bundled MSSQL schema](../../extension/schema_MSSQL.json)
