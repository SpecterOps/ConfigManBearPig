# Share AdminScopes for identical SCCM access

**Decision.** Allow principals in the same SCCM hierarchy to share an
`SCCM_AdminScope` when their complete verified access matches. Reject creating a
separate scope for every principal when their results match. Separate scopes
repeat the same actions. Each principal's `SCCM_HasEffectiveAccess` edge and
its supporting grants preserve that principal's own proof.

The most important check is whether BloodHound can make the right grant easy
to find when the scope is shared. Verify the panel before implementing the design.
Evaluate shared device lists separately for scopes with different complete results.

## What the scope represents

BloodHound follows `SCCM_HasEffectiveAccess` from the acting Windows principal
to the SCCM permissions established for that principal. The collector calculates
those permissions from the grants the principal holds directly or inherits.
The scope is a result in BloodHound. To change the access, change the underlying
grants or membership. An independently qualifying group can have its own scope.
Someone who combines that grant with another gets a result based on their own
verified access.

| From | Edge | To |
|---|---|---|
| User | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Group | SCCM_HasEffectiveAccess | SCCM_AdminScope |
| Computer | SCCM_HasEffectiveAccess | SCCM_AdminScope |

## Rejected alternative: Separate scopes for identical access

- Alice gets the custom SCCM role Application Operator through the Application
  Operators AD group. Bob has a direct grant of the same role. Both grants cover
  the Servers device collection and the Production Apps security scope.
- Both can deploy an application with code they choose that runs as SYSTEM on
  Client1 and Client2. Assume each separately meets the delivery and execution
  conditions. The names, grants, and graph outputs are illustrative.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| AS["Alice's SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| BS["Bob's SCCM_AdminScope"]
    AS -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    AS -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
    BS -->|SCCM_DeployApplication| C1
    BS -->|SCCM_DeployApplication| C2
    linkStyle 0,2 stroke:#237a3b,stroke-width:3px
```

Solid arrows are traversable. Green marks Alice's selected path to Client1.

Both scopes repeat the same two deployment edges. The separate scopes make
attribution easy, but Alice and Bob can keep separate proof even when the
result is shared. If a condition changes what either actor can do, compare the
new complete results and keep them separate wherever those results differ.

### Composition with separate scopes

The action edge identifies Alice's scope. Composition shows how her group
membership leads to the grant that covers Client1. Show each independently
verified route and its supporting grants. In this example, there is one.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    A -->|MemberOf| G["Application Operators: AD Group"]
    G -->|SCCM_IsMappedTo| U["Application Operators: SCCM_AdminUser"]
    U -. SCCM_HasAssignment .-> P["Group grant: SCCM_RoleAssignment"]
    P -. SCCM_Contains .-> R["Application Operator: SCCM_SecurityRole"]
    P -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    P -. SCCM_Contains .-> O["Production Apps: SCCM_SecurityScope"]
    C -. SCCM_HasMember .-> D
    linkStyle 0,1 stroke:#237a3b,stroke-width:3px
    linkStyle 2,4 stroke:#1565c0,stroke-width:2px
```

- Solid arrows are traversable.
- Dotted arrows show supporting information.
- Green marks Alice's selected path.
- Blue marks the membership and grant to review when removing access.

**Remediation.** If Alice's qualifying membership is removed, check her
remaining grants. Omit her deployment edge from the next snapshot if she has
no other route. Bob's direct grant can still support his own edge. Removing
the group's grant could change access for other members as well as Alice.
The collector reports the current run. Reconciliation in BloodHound is outside
this proposal.

## Selected design: Share one AdminScope when all access matches

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Shared SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S
    S -->|SCCM_DeployApplication| C1["Client1: SCCM_ClientDevice"]
    S -->|SCCM_DeployApplication| C2["Client2: SCCM_ClientDevice"]
```

Sharing saves a node and repeats fewer outgoing actions. It works when every
action, target, execution identity, and material condition matches for both
actors. Their informational findings must also remain accurate for both.

Different paths to the same permissions can share the result. Alice's proof
still points to her group membership and its grant. Bob's proof points to his
direct grant. If authorship or an approval rule changes an actor's result,
reflect that difference in the calculated access before comparing scopes.
If Alice loses a grant, the next snapshot recalculates her entry and preserves
Bob's verified result. Both layouts need current evidence after a change.

Composition needs the selected actor as well as the action and target. When
the reviewer opens the shared action edge alone, show clearly labeled proofs
by actor or let the reviewer choose an actor if the panel supports it. The
actor's `SCCM_HasEffectiveAccess` edge is another place to start that view.
[DeployApplication Composition](../edges/SCCM_DeployApplication.md#composition-when-actors-share-an-adminscope)

### Rejected: Share a scope because one action matches

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Incorrectly shared SCCM_AdminScope"]
    B["Bob: User"] -->|"SCCM_HasEffectiveAccess: invalid entry for Bob"| S
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    S -->|"SCCM_RunScript: unsupported for Bob"| D
    linkStyle 1,3 stroke:#c62828,stroke-width:3px
```

If only Alice can run a script on Client1, sharing the whole scope gives Bob
that route as well. Red marks the unsupported entry and its consequence.
Matching role names, collections, or deployment paths cannot establish a match
across both actors' complete access.

## Option: Share the device list for one action

```mermaid
flowchart LR
    A["Alice's SCCM_AdminScope"] -->|SCCM_DeployApplication| T["SCCM_DeviceTargets: verified deployment list"]
    B["Bob's SCCM_AdminScope"] -->|SCCM_DeployApplication| T
    T -->|SCCM_Targets| C1["Client1: SCCM_ClientDevice"]
    T -->|SCCM_Targets| C2["Client2: SCCM_ClientDevice"]
```

Each scope keeps its own action edge and evidence. The list is shared only
when the action and conditions match for every device on it. Alice can keep a
separate script action on her own scope. This example shows the shape of the
option. Two scopes reaching two devices save no edges by sharing the list, so
they would use direct edges. [Shared device targets proposal](2026-12-29-shared-sccm-device-action-results.md)

### How many edges could this save?

Suppose 20 principals can each deploy to the same 1,000 devices. The counts
include their entry edges and the edges needed to reach those devices.
Supporting evidence and collection-level actions are outside the count.

| Layout | Edges | Intermediate nodes |
|---|---:|---|
| One scope per principal, direct device edges | 20,020 | 20 scopes |
| One scope per principal, shared device list | 1,040 | 20 scopes and one device list |
| One shared scope, direct device edges | 1,020 | One scope |

These counts are illustrative. The last row requires the principals' complete
access to match. Sharing one action's device list only requires a match for
that action. Measure how often each kind of match occurs before choosing.

## Before implementing shared scopes

1. Use the same saved input for each layout. Check actors with equal results
   from different grants, an extra action, a different target, or differences
   in execution identity, timing, approval, or informational findings.
2. In BloodHound, open Alice's path to Client1 and then Bob's. Confirm that
   Composition shows each actor's grants, including all valid alternatives.
   Check what the edge panel can explain when opened on its own.
3. Compare a second snapshot after a complete read confirms Alice lost her
   qualifying membership. Bob should keep his route. Any other verified route
   for Alice should remain visible.
4. Compare node and edge counts, proof size, path search, and how easy it is
   to find the grants to change. If the panel cannot identify the right grant
   for the selected actor and target, revisit the presentation before shipping
   shared scopes. Treat any device-list optimization as a separate decision.

These checks have yet to be run against an implementation.
