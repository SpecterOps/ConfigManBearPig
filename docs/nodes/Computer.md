# Computer

**Status.** Current collector output. Native BloodHound AD kind.

**What it represents.** An AD computer account. For example, the machine running
an SMS Provider can also have an SCCM client record and host a SQL instance.
The collector uses the AD security identifier (SID) so this node can merge
with the same computer discovered by SharpHound.

## Why this node exists

The Windows computer is where AD permissions, local administration, and host
services meet. An SCCM client record answers which device SCCM manages. A SQL
server node answers which database instance runs on the computer. Keeping
those records separate lets the graph connect them when the evidence matches.

```mermaid
flowchart LR
    D["Site system's client record: SCCM_ClientDevice"] -->|SCCM_SameHostAs| C["Site system host: Computer"]
    C -->|MSSQL_HostFor| S["SQL instance: MSSQL_Server"]
```

The lines illustrate the relationship kinds when the computer actually hosts
the instance and the client has been matched to the same AD computer.

## Alternatives

- **Use the client record as the computer.** SCCM infrastructure hosts can
  exist without a confirmed client record. An AD computer and its SCCM client
  also have different identifiers and collection evidence.
- **Create a separate SCCM computer kind.** It would duplicate a native AD
  object and make ordinary AD control paths harder to connect.
- **Match by DNS name alone.** A name can be reused or point to a different
  computer. Use the verified identity relationship to correlate the records.

**What to verify.** Check the SID, domain, and the evidence for each role or
host relationship. A connection to the host carries the meaning of its edge.
For example, the selected SMS Provider route has separate source and authority
checks. [Model](../../src/openhound_sccm/models/computer.py) ·
[Host correlation](../edges/SCCM_SameHostAs.md) ·
[SMS Provider host route](../edges/SCCM_AssignFullControl.md#case-an-sms-provider-computer)
