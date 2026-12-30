# SCCM_Controls

Status: selected and traversable, pending implementation. The current
collector emits these site relationships as `SCCM_Contains`.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_Site | SCCM_Controls | SCCM_Collection |
| SCCM_Site | SCCM_Controls | SCCM_SecurityRole |
| SCCM_Site | SCCM_Controls | SCCM_AdminUser |

The edge continues a site takeover path to the SCCM objects controlled through
that site. Carry over the existing coverage for non-secondary sites and global
objects in the same SCCM hierarchy. Use the site type, hierarchy root, and
object identity as evidence. A path to a collection member's device or an
administrator record's mapped AD identity requires an independently verified edge.

## Composition and remediation

```mermaid
flowchart LR
    A["Alice's effective SCCM permissions"] -->|SCCM_HasFullControl| S["PS1: SCCM_Site"]
    S -->|SCCM_Controls| C["Servers: SCCM_Collection"]
    S -->|SCCM_Controls| R["Application Author: SCCM_SecurityRole"]
    S -->|SCCM_Controls| U["Bob: SCCM_AdminUser"]
    G["Bob's grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> C
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
```

Solid arrows are traversable. Dotted arrows are informational. Green marks the
selected path to Servers. In the site's edge Composition, show the site and the
selected destination with the hierarchy evidence for that pair. The dotted link
illustrates how a separate assignment can reference the same object.

For remediation, review the incoming site takeover edge and its Composition
for the grants or other access that enable site control. A grant that references
the same collection might be unrelated to the takeover.

Before implementation, verify all three destination kinds, exclusion of secondary
sites and objects in a different hierarchy, and the separate traversal behavior
of [SCCM_Contains](SCCM_Contains.md).
