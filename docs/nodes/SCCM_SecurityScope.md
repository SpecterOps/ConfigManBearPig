# SCCM_SecurityScope

**Status.** Selected permission design. The collector has scope evidence on
current relationships. It does not yet emit these scope nodes.

**What it represents.** An SCCM boundary on objects an administrator can act on,
such as the Production Apps scope. A collection can limit which devices or
users an action targets. A security scope can limit which application or other
SCCM object the actor can use, depending on the operation.

## Why this node was chosen

Two grants can name the same role and collection but apply to different SCCM
objects. Composition can show, for example, which grant applies to Production
Apps and which applies only to Test Apps. Each scope appears as an object the
viewer can recognize and trace back to the right grant.

```mermaid
flowchart LR
    A["Alice's author grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> P["Production Apps: SCCM_SecurityScope"]
    B["Bob's author grant: SCCM_RoleAssignment"] -. SCCM_Contains .-> T["Test Apps: SCCM_SecurityScope"]
    A -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    B -. SCCM_Contains .-> C
```

## Alternatives

- **Show the scope only as a text label on the role.** The role can be reused
  with multiple scopes. A label on the role alone obscures the boundary of
  each grant and which association to change.
- **Use the collection to stand in for the scope.** The collection describes
  the deployment audience. It does not show which applications or other objects
  the grant covers.
- **Make access to a scope an attack-path step.** Which scope applies depends
  on the operation and object. A scope alone does not confer the grant.

**What to verify.** Check the source scope and its hierarchy, the grant that
names it, and how the operation applies it. Preserve explicit boundaries such
as All when verified. Missing scope evidence does not establish unrestricted
authority. Review the grant or object-to-scope association that actually
supports the path. [Selected assignment layout](../proposals/2026-12-08-permission-edge-review.md#selected-supporting-relationships) ·
[Grant component edge](../edges/SCCM_Contains.md)
