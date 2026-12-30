# SCCM_AdminUser

**Status.** Current collector output. The permission design keeps the node and
changes how its grants are represented.

**What it represents.** An SCCM administrator record from `SMS_Admin`. SCCM
records the Windows identity to which the grants belong, often an AD user or
group. The collector keys the record by the logon name and hierarchy root and
uses `SCCM_IsMappedTo` to link the verified Windows identity.

## Why this node exists

The record is where someone reviewing SCCM can find and change the source
grants. It can be reached in BloodHound from its mapped identity or, in the new
design, through site control. Those paths have different meanings. Site control
can reach the record as an SCCM object. Using a principal's privileges goes
through that principal's calculated access.

```mermaid
flowchart LR
    G["Application Authors: Group"] -->|SCCM_IsMappedTo| A["Authors: SCCM_AdminUser"]
    S["PS1: SCCM_Site"] -->|SCCM_Controls| A
    A -. SCCM_HasAssignment .-> R["Author grant: SCCM_RoleAssignment"]
```

## Alternatives

- **Put the grants directly on the AD identity.** SCCM administrator records are
  specific to their hierarchy and own the grants someone changes in SCCM.
- **Require a personal administrator record to start an action path.** A person
  can combine grants from several group records while having no personal record.
- **Treat the record as an AD account that can be taken over.** The mapping goes
  from the Windows identity to its SCCM record. Reaching the record through site
  control supplies no route back to the Windows identity.

**What to verify.** Check the record, matched identity, hierarchy, and which
source grants belong to it. The new design uses a node for each grant in place
of the current direct `SCCM_IsAssigned` links. [Model](../../src/openhound_sccm/models/sccm_admin_user.py) ·
[Identity mapping](../edges/SCCM_IsMappedTo.md) ·
[Grant ownership](../edges/SCCM_HasAssignment.md)
