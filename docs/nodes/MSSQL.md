# MSSQL

**Status.** Secondary kind on SQL nodes in current output.

**What it represents.** The collector adds `MSSQL` to the nodes whose concrete
kind starts with `MSSQL_`. A database has both `MSSQL_Database` and `MSSQL` on
the same node. The broad kind also covers SQL instances discovered without a
verified SCCM association.

## Why this kind is used

It lets BloodHound group SQL objects while preserving the concrete kinds for
instances, databases, logins, users, and roles. Those distinctions carry the
scope of the permissions shown in a path.

## Alternatives

- **Use one kind for all SQL objects.** The viewer could no longer tell from
  the node kind whether a permission applies to an instance or one database.
- **Label SQL nodes as SCCM objects instead.** The collector also finds SQL
  instances with no verified SCCM database. SQL object kinds are also defined
  by the MSSQL schema and can be used by other producers.

**What to verify.** Use the concrete kind and source evidence to tell whether an
instance is SCCM-linked and whether the database information was inferred.
[Output code](../../src/openhound_sccm/convert_pipeline.py#L177) ·
[Bundled MSSQL schema](../../extension/schema_MSSQL.json)
