# SCCM_Site

**Status.** Current collector output. The permission design retains this kind.

**What it represents.** A Configuration Manager site, such as the PS1 primary
site. The collector combines SCCM, site configuration, and directory evidence.
The node ID is the site code. The hierarchy root code identifies its environment.

## Why this node exists

A site is a management boundary. Its SMS Provider host, database, and clients
are separate objects. The graph can show which infrastructure gives control of
the site and which clients are assigned to it. The site also gives independently
verified full control a clear destination.

```mermaid
flowchart LR
    A["Verified SCCM_AdminScope"] -->|SCCM_HasFullControl| S["PS1: SCCM_Site"]
    S -->|SCCM_HasClient| D["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
```

The incoming edge is selected for the new design. The site-to-client edge is
already emitted. Inferred client placements carry separate provenance.

## Alternatives

- **Use the site server computer as the site.** Hosting or controlling a site
  component and holding site-wide SCCM authority require different evidence.
- **Use one node for the entire SCCM hierarchy.** This hides which site owns
  each client and can hide limits on how authority propagates between sites.
- **Repeat every broad administration action against every client.** A verified
  site summary can represent the shared broad authority. Keep restricted routes
  that remain independently usable after removing the broad grant.

**What to verify.** Check site type, hierarchy, client placement, and the
specific relationship that justifies movement between sites. Collection object
control and site-client placement have separate edges. [Model](../../src/openhound_sccm/models/sccm_site.py) ·
[Client placement](../edges/SCCM_HasClient.md) ·
[Site replication](../edges/SCCM_AdminsReplicatedTo.md) ·
[Site control](../edges/SCCM_Controls.md)
