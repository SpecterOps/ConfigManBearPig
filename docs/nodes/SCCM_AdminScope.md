# SCCM_AdminScope

**Status.** Selected permission design. Implementation and final identity rules
are pending.

**What it represents.** The SCCM access verified for an acting Windows principal.
Calculate it from the grants that actually apply, including direct grants and
grants inherited through verified AD membership. It is a calculation for the
current run. There is no SCCM AdminScope object for an administrator to edit.

## Why this node was chosen

Alice might get code authoring through one group and deployment permission
through another. Bob might belong to just the first group. The whole action
belongs to Alice's verified access, while Composition shows both groups and
grants that justify it. Neither group record alone explains the result.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
```

## Alternatives

- **Start every action from an SCCM administrator record.** Alice can inherit two
  group grants without having a personal record. Inventing a record would hide
  the actual owners of the grants.
- **Start the complete action at one contributing role or group.** Bob could
  follow Alice's complete action even though he holds only one requirement.
- **Emit every action directly from every principal.** When done with full proof
  this can be accurate. A separate scope gives the verified result a useful
  place in the graph and lets equivalent results share outgoing edges.
- **Keep one scope per acting principal, even when results match.** Rejected.
  Separate scopes repeat the same outgoing actions. Shared scopes preserve
  each actor's own entry and source grants. Verify that Composition makes the
  proof for the selected actor easy to find.
  [Standalone AdminScope decision](../proposals/2026-12-29-sccm-adminscope-per-principal.md)

**What to verify.** Share a scope only when the complete calculated results
match. Keep the proof for each principal separate in Composition. A deployment
only one principal can use, or a condition only one can meet, must stay out of
the other principal's paths. The selected design calculates role-edit outcomes
separately and does not create an intermediate scope for hypothetical rights.
[Effective access edge](../edges/SCCM_HasEffectiveAccess.md) ·
[Sharing rules](../proposals/2026-12-08-permission-edge-review.md#sharing-calculated-access)
