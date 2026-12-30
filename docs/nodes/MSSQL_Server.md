# MSSQL_Server

**Status.** Current collector output. Kind defined by the bundled MSSQL schema.

**What it represents.** One SQL Server instance. The collector combines instance
discovery, registry observations, and SCCM site information. It identifies the
instance by the SQL host's SID and port. A discovered instance can appear even
if the collector has no evidence that it serves SCCM.

## Why this node exists

A computer can host more than one SQL instance. Each instance can have different
logins, roles, and databases. An instance node gives SQL permissions their own
destination and lets the graph explain when an SCCM site database is involved.

```mermaid
flowchart LR
    H["SQL host: Computer"] -->|MSSQL_HostFor| S["SQL instance: MSSQL_Server"]
    S -->|MSSQL_Contains| D["Site database: MSSQL_Database"]
```

## Alternatives

- **Use the Windows computer as the SQL server.** This combines distinct
  instances and can apply a login or role from one instance to another.
- **Only create instances with a known SCCM database.** A separately discovered
  instance can still have useful, instance-specific evidence. The collector
  leaves the SCCM database and role details absent for unrelated instances.
- **Use the hostname alone as the instance ID.** The port is part of the identity
  used to distinguish instances on the same host.

**What to verify.** Check the host identity, port, discovery source, and SCCM
database association separately. A discovered instance by itself supplies no
proof that a particular site uses it. [Model](../../src/openhound_sccm/models/mssql_server.py) ·
[Instance discovery](../../src/openhound_sccm/transforms.py#L4161) ·
[Host relationship](../edges/MSSQL_HostFor.md)
