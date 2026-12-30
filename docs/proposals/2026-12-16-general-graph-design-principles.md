# General graph design principles

**Status:** design record, December 16, 2026. This document records reusable
principles for future collector designs. Its examples are illustrative; they
are not implemented features, approved schema changes, or a claim about a
particular product's permission rules. The owner must review each technology's
design and evidence before implementation.

The [SCCM permission-based edge proposal](2026-11-20-sccm-permission-edges.md)
and [permission edge review](2026-12-08-permission-edge-review.md) record the
related SCCM design. Diagrams with SCCM relationship names illustrate that
selected design. Each relationship still needs its own evidence and checks.

## Shared group paths when an individual deny can override a grant

**Problem:** A graph path through a group can suggest that every member can
perform an action. In some technologies, a person's separate deny overrides a
grant inherited from that group. A normal membership path does not stop to
evaluate that person's deny. Importing more membership information later could
create an incorrect path even if the original known members all qualified.

**Decision:** A shared group action path must be accurate for every actor able
to follow it, including actors whose membership is revealed by a later import.
For a technology where a personal deny can override a group grant, the grant
alone is not enough to justify a shared action path. Default to separately
calculated actor paths unless the technology's actual rules establish that the
shared path is safe for all possible actors who can reach it. Evaluating only
currently known group members does not establish that guarantee.

Calculate effective access using the target technology's rules for grants,
denies, membership, action and resource boundaries. A permission absent from
one assignment is not necessarily an overriding deny. Apply each technology's
rules rather than assuming that all products resolve conflicts alike.

### Worked example: Alice's deny overrides a group grant

**Example:** This hypothetical technology uses an overriding deny. Alice and
Bob are members of the Operations group. Operations is assigned a role that
grants Modify on a scope containing Client1. Alice is separately assigned a
different role that denies Modify on a scope containing Client1. Bob has no
applicable deny. Each role assignment retains its own role, effect, action and
scope; the two scopes need not be the same object as long as both cover Client1.
Assume the necessary membership and permission evidence is complete, and all
other requirements for the action are satisfied. Alice is denied; Bob is allowed.

**Legend**

- Solid arrows are traversable paths.
- Dotted arrows are informational support in the Composition view.
- Green highlights the selected attack path.
- Red highlights a rejected connection or an explicitly labelled annotation.
- Relationship names in this general example are descriptive placeholders, not
  approved graph kinds.

**Proposed path:** Bob enters his own calculated access and reaches Client1.
No Modify path is created for Alice based on the denied permission.

```mermaid
flowchart LR
    B["Bob: user"] -->|"Has effective access"| S["Bob's calculated access"]
    S -->|"Modify"| C["Client1: resource"]
    N["Alice has no Modify path from this permission result<br/>(annotation, not a graph node)"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

**Composition and remediation:** The diagram explains Bob's path and Alice's
different result. Assignment lines describe hypothetical supporting evidence;
they do not establish proposed evidence kinds. Removing the Operations grant
can remove Bob's route, but check for other grants before concluding that his
access is gone. Removing Alice's deny can change her result and must trigger a
fresh calculation before describing her access.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    G -.->|"Assigned grant role: scope contains Client1"| C["Client1: resource"]
    A -.->|"Assigned deny role: scope contains Client1"| C
    B -->|"Has effective access"| S["Bob's calculated access"]
    S -->|"Modify"| C
    linkStyle 2 stroke:#1565c0,color:#1565c0,stroke-width:3px
    linkStyle 4,5 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

Blue marks an assignment to review for remediation; dotted lines remain
informational. The diagram does not prescribe how a product stores evidence.

**Role and scope detail:** The dotted lines summarize the assignment evidence;
they do not mean that the group or user directly owns a resource permission.
The following diagram expands the hypothetical inputs. Its dotted arrows are
explanatory, not proposed graph relationships. Both scopes contain Client1;
neither scope needs to contain every resource covered by the other.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    G -.->|"Holds assignment"| GA["Operations grant assignment"]
    A -.->|"Holds assignment"| DA["Alice's deny assignment"]
    GA -.->|"Assigned role"| GR["Grant role: Modify allowed"]
    DA -.->|"Assigned role"| DR["Deny role: Modify denied"]
    GA -.->|"Assignment applies to"| GS["Grant scope"]
    DA -.->|"Assignment applies to"| DS["Deny scope"]
    GS -.->|"Contains"| C["Client1: resource"]
    DS -.->|"Contains"| C
```

The diagram illustrates a product where assignments pair a role with a scope;
other products may attach permissions, effects or boundaries differently. The
collector must follow the actual product's rules, including whether its scope
contains a resource and whether an assignment applies to the acting identity.
No new evidence node, relationship kind or interface feature is approved here.

**What to do:** Collect and retain each relevant user and group assignment with
its own role, permission effect, action and scope. Resolve verified membership
and test the scopes against the particular resource. Apply the technology's
precedence rules for Alice and Bob separately. Here, suppress Alice's Modify
path and create Bob's only if all required conditions are established. If the
deny covers Client1 but not Client2, evaluate Client2 separately; never extend
the denial beyond its verified boundary.

**What not to do:** Do not discard Alice's direct role because her group has a
grant, treat a role's missing grant as an overriding deny, or apply a deny to
every resource merely because another assignment covers a broader scope. Do not
put the action after Operations just because Bob is allowed: Alice could still
follow the group path. Do not merge roles and scopes into an unpaired list that
can apply one assignment's effect to another assignment's boundary.

**Before drawing the path**

- Verify the acting identity and every membership chain needed for its access.
- Verify the applicable grants and denies, their actions and resource boundaries,
  and the technology's actual conflict rules.
- Verify all other conditions required for the particular action and target.
- Keep incomplete or unresolved evidence distinct from a confirmed denial;
  withhold an action path that the available evidence cannot justify and explain
  the missing evidence.
- Check every incoming route to a shared access node and every outgoing action.
  Every actor who can enter it must qualify for every action it exposes.

### Rejected alternative: put the action after the group

**Problem:** Bob can modify Client1, but Alice cannot. If Operations has the
action path, Alice can follow her membership into it and incorrectly reach
Client1. The shared path works only when the technology's rules guarantee that
every actor able to reach it qualifies, including actors revealed later.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    G -->|"Has effective access: rejected"| S["Shared access"]
    S -->|"Modify: incorrect for Alice"| C["Client1: resource"]
    linkStyle 1,2 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: check only members known today

**Problem:** A shared path may be correct for all members currently collected,
then become misleading when a later import adds Alice's membership. Avoiding
that problem by finding and repairing old paths after each future upload would
make reconciliation cumbersome. Do not rely on current membership alone to
prove a shared path safe.

```mermaid
flowchart LR
    B["Bob: known member"] -->|"MemberOf"| G["Operations: group"]
    A["Alice: membership imported later"] -->|"MemberOf"| G
    G -->|"Shared Modify: rejected"| C["Client1: resource"]
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Rejected alternative: show a separate deny and keep the group action

**Problem:** Displaying Alice's deny as supporting evidence does not prevent a
path finder from following her membership and the group action. Similarly,
omitting Alice's personal access edge does not remove the group path. The
traversable paths themselves must avoid the unsupported result.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    G -->|"Modify: rejected"| C["Client1: resource"]
    A -.->|"Deny: informational evidence"| C
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Tradeoffs, limits and verification

Individual paths can increase graph size and collection work. Measure a
representative environment and compare safe sharing options, but do not trade
away path accuracy to reduce relationship counts. An actor may have a separate
path to change a deny, obtain another identity or otherwise gain access; model
such a route only when its own conditions are established, separately from
present access.

The graph describes a collection-time snapshot. A later permission or membership
change can make even an individually calculated result stale. Protection against
newly imported membership creating an unsupported shared-group path does not
make old permission data current automatically. Record collection limitations
and refresh requirements for each actual implementation.

**Evidence and checks:** This is a hypothetical example, not a lab result. For
each future technology, verify its actual conflict and membership rules against
authoritative sources and representative tests. Test an allowed member, a
denied member, nested memberships, unrelated actions and resources, incomplete
evidence, and a later membership import. While Alice's deny applies, confirm
that she cannot Modify Client1 as herself through any route. Test separately
any path that changes the acting identity or removes the deny. Verify that
Alice can perform the change, that it takes effect, and that the identity
acting afterward has effective Modify access to Client1.

**Worked check.** Give Bob effective Modify access. First test Alice with no
way to act as Bob or change the deny. She must have no Modify path to Client1.
Then give her an independently verified way to act as Bob for this action.
The green route must now reach Client1 through Bob. The red group shortcut
would still let Alice bypass her deny while acting as herself.

```mermaid
flowchart LR
    A["Alice: user"] -->|MemberOf| G["Operations: group"]
    G -->|"Modify: rejected while Alice's deny applies"| C["Client1: resource"]
    A -->|"Verified ability to act as Bob"| B["Bob: user"]
    B -->|"Modify as Bob"| C
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
    linkStyle 2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Shared group paths when grants cannot be overridden by a deny

**Problem:** Calculating a separate action path for every person can repeat the
same result many times. When a group grant gives every actor who can follow the
group path the same action on the same resource, the group path can express
that shared access without those repeated individual paths.

**Decision:** A shared group action path is acceptable when the technology's
verified rules and the collected evidence establish that every actor who can
traverse to the group qualifies for that complete action on the resource,
including actors whose membership is imported later. The absence of overriding
denies helps, but does not by itself prove the path is safe: the grant, its
boundaries, the meaning of membership, and any other conditions still matter.
Apply the target technology's rules rather than assuming that every permission
system combines grants in the same way.

### Worked example: one group supplies the complete action

**Example:** In this hypothetical technology, group membership gives each
member the Operations group's grant; no separate deny can override that grant.
Operations has a role assignment that grants Modify on a scope containing
Client1, and that assignment and the other verified conditions establish the
complete Modify action for all members. Alice and Bob are members. Alice also
has a separate user role assignment whose scope contains Client1, but that role
does not grant Modify. In this hypothetical technology that absence is not an
overriding deny, so the group grant still applies. The same group-grant rule
applies to any later imported member who can reach Operations through the graph.

**Rule:** Both Alice and Bob can use the shared path, as can a later imported
member whose membership path accurately represents authority under this
technology's rules. The group supplies the entire action independently of any
private assignment held by Alice or Bob.

**Legend**

- Solid arrows are traversable paths.
- Dotted arrows are informational support in the Composition view.
- Green highlights the selected attack paths.
- Red highlights a rejected connection.
- Blue highlights an assignment that may be removed for remediation.
- Relationship names are descriptive placeholders, not approved graph kinds.

**Proposed paths**

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    G -->|"Has effective access"| S["Group's calculated access"]
    S -->|"Modify"| C["Client1: resource"]
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Composition and remediation:** The group grant and its Client1 boundary
explain both paths. Removing the grant can break the shared route; removing a
person's membership can break that person's route. Check for other grants and
membership paths before concluding that access is removed. The dotted assignment
is hypothetical supporting evidence and does not prescribe a new graph kind.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    G -->|"Has effective access"| S["Group's calculated access"]
    S -->|"Modify"| C["Client1: resource"]
    G -.->|"Assigned grant role: scope contains Client1"| C
    A -.->|"Assigned role: no Modify grant in its scope"| C
    linkStyle 0,1,2,3 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 4 stroke:#1565c0,color:#1565c0,stroke-width:3px
```

The two dotted lines summarize distinct role assignments, each with its own
scope; they are not direct resource permissions. Their expanded form is:

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    G -.->|"Holds assignment"| GA["Operations grant assignment"]
    A -.->|"Holds assignment"| UA["Alice's other assignment"]
    GA -.->|"Assigned role"| GR["Grant role: Modify allowed"]
    UA -.->|"Assigned role"| NR["Other role: no Modify grant"]
    GA -.->|"Assignment applies to"| GS["Grant scope"]
    UA -.->|"Assignment applies to"| NS["Other scope"]
    GS -.->|"Contains"| C["Client1: resource"]
    NS -.->|"Contains"| C
```

These explanatory scope and role nodes are not approved graph kinds. In a
different technology a role's negative setting may mean something else: verify
the actual semantics instead of equating No, absence and an explicit deny.

**What to do:** Keep group and user role assignments paired with their own
scopes and permission effects. Verify that the group assignment independently
provides the complete action on Client1 to every actor who can traverse the
group path, including later imports. Combine Alice's other assignment only for
additional actions it actually supplies under that technology's rules.

**What not to do:** Do not treat Alice's role without a Modify grant as an
overriding deny in this example. Do not assume the absence of overriding denies
makes every group path safe, or apply the group's grant outside its own scope.
Do not give Bob a capability that depends on Alice's separate role.

**Before drawing the shared path**

- Confirm that the technology grants this action to every actor represented by
  the membership paths, including applicable nested membership.
- Confirm that no technology rule or condition can make the group grant
  ineffective for an actor who can traverse the path.
- Confirm that the group alone supplies the complete action and that the grant
  covers Client1; do not borrow another person's private permissions or a
  different grant's resource boundary.
- Confirm that every actor entering shared calculated access qualifies for
  every outgoing action and every target it exposes, including targets reached
  through a collection or other shared destination.
- Treat missing grant, membership or boundary evidence as uncertainty. Withhold
  unsupported paths and explain what could not be verified.

### Rejected alternative: put Alice's combined access on the group

**Problem:** In this variant, Operations grants only the first permission
needed for the action. Alice has a separate assignment supplying the remaining
permission; Bob does not. Even without overriding denies, putting the combined
action after Operations incorrectly lets Bob reach Client1. Calculate Alice's
complete action for Alice. The group can still have a separate shared path for
any complete action that it independently supplies to all its members.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    B["Bob: user"] -->|"MemberOf"| G
    A -.->|"Separate required grant"| E["Supporting permission evidence"]
    G -->|"Combined action: rejected"| C["Client1: resource"]
    linkStyle 3 stroke:#c62828,color:#c62828,stroke-width:3px
```

### Alternative: calculate each member's complete access individually

This can correctly represent the same access when each actor's evidence is
complete. It is not selected for an independently sufficient group path that
is proven safe for all traversable actors: it repeats paths and can omit a
member whose membership is imported later. Individual calculation remains
necessary for capabilities that arise only from an actor's combination of
assignments or when group-wide safety cannot be established.

```mermaid
flowchart LR
    A["Alice: user"] -->|"Has effective access"| AS["Alice's calculated access"]
    B["Bob: user"] -->|"Has effective access"| BS["Bob's calculated access"]
    AS -->|"Modify"| C["Client1: resource"]
    BS -->|"Modify"| C
```

### Tradeoffs, limits and verification

Sharing can reduce repeated relationships, but its value depends on the actual
environment and graph; measure it. A later membership import is safe only if the
path's guarantee holds for that actor and the imported membership really conveys
the group's authority. A later change to the grant, resource, or technology's
rules can still make the collected snapshot stale; refresh requirements remain.

**Evidence and checks:** This example is hypothetical, not a lab result. For
each actual technology, establish the grant and membership rules from
authoritative evidence and representative tests. Test direct and nested members,
a later membership import, different resource boundaries, incomplete evidence,
and a person whose complete action depends on an additional private grant. The
SCCM-specific application is recorded in the linked SCCM proposal and needs its
own verification; this general example does not establish SCCM behavior.

## A complete path must describe actions the actor can perform

**Decision:** Each traversable path must represent a sequence the actor can
actually perform under the stated conditions. Check the complete path, not just
whether each connection looks reasonable on its own. The examples below are
hypothetical: descriptive relationship names do not approve graph kinds or
establish any product's behavior.

**Legend for the following examples**

- Solid arrows represent traversable relationships.
- Dotted arrows represent informational evidence, not attack-path steps.
- Green highlights the selected attack path or the part reachable before a
  non-traversable relationship.
- Blue highlights the source assignment or association to review for remediation.
- Red highlights a rejected connection; an annotation explicitly says when it
  is not a graph node.
- Evidence, collection results and conditions that are not modeled as nodes are
  described in the text, not implied to be graph features.

### Every route into a shared node must support its outgoing paths

**Problem:** Alice can deploy chosen code to every member of Servers. Bob can
only edit its membership. If both can enter the same collection node and its
outgoing membership paths imply execution, Bob incorrectly reaches Client1.

**Rejected alternative: share the collection for both actions**

```mermaid
flowchart LR
    A["Alice: can deploy"] -->|"Deploy"| S["Servers: collection"]
    B["Bob: can edit membership"] -->|"Edit membership: rejected traversal"| S
    S -->|"Execution reaches member"| C["Client1: resource"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Selected approach:** Only use a shared destination when every traversable
incoming path justifies every outgoing action and every reachable target. Keep
Bob's partial permission informational unless a separately justified route
shows what he can actually achieve. A different graph shape may be safe if it
preserves that distinction. Check existing as well as new incoming paths and
members added by later imports; a collection summary requires complete coverage.

```mermaid
flowchart LR
    A["Alice: user"] -->|"Deploy"| S["Servers: execution-qualified collection"]
    S -->|"Execution reaches member"| C["Client1: resource"]
    B["Bob: user"] -.->|"Can edit membership: evidence"| S
```

**Evidence and checks:** Confirm the complete action for every incoming route
and target. Test partial permissions, new incoming relationships, nested or
later-imported members, and targets with different conditions. This example
does not claim that any particular collector already supports these paths.

#### Keep group membership separate from action targets

A resource group can contain more than one type of target for the same action.
For example, both virtual machines and managed app services can run deployed
code. Each can require different permissions, run code under a different
identity, and give the actor different onward access. Check what the action
does on each target type and which individual targets qualify.

Suppose Alice can deploy code to a VM in Production, and Bob can deploy code
to an app service in Production. If both paths enter the same group and follow
its membership links, BloodHound would show both actors reaching both targets.

```mermaid
flowchart LR
    A["Alice"] -->|Deploy code| G["Production resource group"]
    B["Bob"] -->|Deploy code| G
    G -->|"Member path: unsupported for Bob"| V["Virtual machine"]
    G -->|"Member path: unsupported for Alice"| P["Managed app service"]
    linkStyle 2,3 stroke:#c62828,stroke-width:3px
```

Red marks links that would give at least one actor unsupported access.

The same problem can occur when all members are the **same type**. SCCM
separates user and device collections. Even in an SCCM device collection, one
client can be due to run a package while another has already run it and is set
to **Never rerun**. The collection tells us where the deployment is aimed. The
schedule and client history tell us which device a hijack can reach.
[SCCM package example](2026-12-29-shared-sccm-device-action-results.md#example-which-clients-will-run-a-deployed-package-again)

**Design rule.** Keep membership visible as supporting evidence. Draw a
traversable action to each verified target by default. If repeating the same
target list adds many edges, share the list only when every incoming action
independently supports every target, with the same effect and conditions. Keep
each actor's proof in Composition so the reviewer can see which grant to change.

An action can still end at the group when it shows authority over the group
itself. Following that path to a member requires evidence that the same action
reaches that member.

### Preserve proven authority over a confirmed empty container

**Problem:** Removing an established container-level action solely because the
container has no members hides authority the actor still holds. Inventing a
member to complete the path would instead claim access to a target that is not
present.

**Example**

- Alice has Author and Deployer role assignments over Production Objects and the
  Servers container. These are illustrative product roles, not AD groups.
- The product's verified rules establish that Alice can supply chosen code and
  arrange its deployment to Servers, including while Servers is empty.
- A successful, complete membership observation confirms zero current members.
- Bob has only Author over the same boundaries and lacks deployment authority.

**Decision:** Preserve Alice's proven action to the confirmed empty container.
Explain that it represents deployment authority and identifies no current member
targets. Bob's incomplete permission combination still does not qualify.

Show the verified acting identity, its calculated access and the action ending
at Servers. Retain the contributing assignments, code-control evidence, product
conditions, and the time and completeness of the membership observation.
Do not draw Client1 or Client2 as a member merely because either might join later.

Emptiness supplies no missing permission, executable content, approval or required
future event. A failed or partial membership read cannot establish emptiness.
If membership changes, check each new target against the action's requirements
before allowing a member-level path.

This is a hypothetical general example, not a claim that every product permits
deployment to an empty container. The technology-specific rules must establish
the authority before this representation applies.

**Selected path**

```mermaid
flowchart LR
    A["Alice: user"] -->|"Has effective access"| S["Calculated access"]
    S -->|"Can deploy chosen code"| C["Servers: container; confirmed empty"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

**Composition and remediation**

```mermaid
flowchart TB
    A["Alice: user"] -->|"Has effective access"| S["Calculated access"]
    S -->|"Can deploy chosen code"| C["Servers: container; confirmed empty"]
    A -.->|"Assigned role: Production Objects; Servers"| R1["Author: role"]
    A -.->|"Assigned role: Production Objects; Servers"| R2["Deployer: role"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2,3 stroke:#1565c0,color:#1565c0,stroke-width:3px
```

The labels describe a conceptual model, not approved graph kinds. The paired
assignments, chosen-code control and complete zero-member observation justify
the result; empty membership establishes no device execution.

Legend:

- Solid arrows represent traversable actions; green highlights the selected path.
- Dotted arrows are informational assignments.
- Blue identifies assignments to review for remediation.
- Red identifies rejected connections or an explicitly labelled missing-result annotation.

Remove or restrict a contributing authoring or deployment assignment to break
this route. Check independent grants and retained objects before claiming access
is removed; emptying the container does not remove the authority.

**Considered alternative: omit the action until a member appears**

Omission avoids displaying an action with no current member target, but hides
Alice's established authority. It is possible, but the selected design retains
that authority and explains the confirmed empty membership.

```mermaid
flowchart LR
    A["Alice: user"] -->|"Has effective access"| S["Calculated access"]
    N["Missing result: Alice retains authority over empty Servers.<br/>Annotation, not a graph node."]
    style N fill:#ffebee,stroke:#c62828,color:#c62828
```

**Rejected alternative: invent a future member target**

Client1 is not currently a member of Servers. A possible future membership does
not justify a present member link or a path from Alice to Client1.

```mermaid
flowchart LR
    S["Calculated access"] -->|"Can deploy chosen code"| C["Servers: container; confirmed empty"]
    C -->|"Has member: rejected future target"| C1["Client1: resource"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Limits and checks:** Apply this principle only when evidence establishes
authority over the container itself. An action that requires an identified
member still needs that member; emptiness cannot waive the action's conditions.
Distinguish confirmed zero members from unknown or incomplete observations as
described in [the missing-evidence rule](#distinguish-missing-evidence-from-confirmed-lack-of-access).
Audit other outgoing paths so the empty container cannot imply member-level
access indirectly.

**What did the membership read establish?** In the SCCM application example,
Alice can supply chosen code and has deployment authority over Servers. A
traversable arrow into Servers also exposes its outgoing device membership
paths. The result depends on what the collector could verify for those devices.

| What SCCM returned for Servers | What the graph can show |
|---|---|
| A complete list with zero members | Show the proven deployment action to Servers. Explain that it has zero current device targets. The path ends at the collection. |
| Client1, followed by a failure | If Client1's membership and every execution condition for it were verified, show the action directly to Client1. Withhold the whole-Servers shortcut and report the incomplete membership read. |
| A failure before any members were returned | Report unknown membership. Withhold the whole-Servers shortcut. Show an individual device only if independent evidence proves its complete route. |

The middle case has one verified destination. A collection shortcut could
reach another device whose execution conditions were never checked.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's calculated access: SCCM_AdminScope"]
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    S -->|"SCCM_DeployApplication: rejected, full coverage unknown"| C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| D
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
```

The [SCCM incomplete-membership example](2026-12-08-permission-edge-review.md#membership-collection-is-incomplete)
also covers reporting the gap when Client1 has an independently supported route.

Test complete empty membership, insufficient permissions, failed or truncated
reads, and changes between empty and populated membership. Confirm that new
targets qualify and obsolete member links disappear under the actual
[import behavior](#explain-snapshots-changes-and-later-imports).
The selected SCCM application is documented for
[applications](../edges/SCCM_DeployApplication.md),
[baselines](../edges/SCCM_DeployBaseline.md),
[classic packages/programs](../edges/SCCM_DeployPackage.md) and
[task sequences](../edges/SCCM_DeployTaskSequence.md). Those design selections
do not validate future collector output or waive HijackDeployed future-run
requirements.

### Combine permissions for the actor who holds them

**Problem:** Alice belongs to Authors and Deployers. Authors supplies one
required permission and Deployers supplies another; together they let Alice
act on Client1. Bob belongs only to Authors. Putting the combined action after
Authors would incorrectly give Bob Alice's extra permission.

**Selected approach:** Establish the verified membership and combine the
applicable permissions for Alice. Keep each grant paired with its own action
and resource boundaries. Do not widen one permission using a different grant's
scope unless the target technology's verified rules explicitly allow it.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G1["Authors: group"]
    A -->|"MemberOf"| G2["Deployers: group"]
    B["Bob: user"] -->|"MemberOf"| G1
    A -->|"Has calculated access"| S["Alice's combined access"]
    S -->|"Complete action"| C["Client1: resource"]
    G1 -.->|"First required grant: Client1"| C
    G2 -.->|"Second required grant: Client1"| C
```

**Rejected alternatives:** Checking each assignment alone misses Alice's real
combined capability. Putting it on Authors gives Bob a capability he lacks.
Combining unrelated resource boundaries can likewise invent access to Client2.

```mermaid
flowchart LR
    B["Bob: user"] -->|"MemberOf"| G["Authors: group"]
    G -->|"Alice's combined action: rejected"| C["Client1: resource"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Evidence and checks:** Verify membership, nesting, each required permission
and its boundary. Test an actor with the complete combination, an actor with
only one part, and assignments covering different resources.

### Start the access path at the identity that can act

**Decision.** When an application authorizes identities from another system,
start the traversable access path at the verified identity that can exercise
the permissions. In Composition, show the identity mappings, memberships,
and application grants that explain the path. If an application account can
act independently, evaluate the permissions of that account separately.

**Why it matters in SCCM.** Alice belongs to the AD groups Application Authors
and Application Deployers. SCCM has an administrator record for each group.
One record supplies the permission to create an application with code Alice
chooses. The other supplies the permission to deploy it. Assume the grants
apply to the same application scope and target device, and the delivery and
execution requirements are verified. Alice can do both through her AD account
even though SCCM has no individual administrator record for her. Bob belongs
only to Application Authors and can supply code but cannot deploy it through
these grants.

```mermaid
flowchart LR
    A["Alice: AD User"] -->|MemberOf| G1["Application Authors: AD Group"]
    A -->|MemberOf| G2["Application Deployers: AD Group"]
    B["Bob: AD User"] -->|MemberOf| G1
    G1 -->|SCCM_IsMappedTo| R1["SCCM administrator record: authoring grant"]
    G2 -->|SCCM_IsMappedTo| R2["SCCM administrator record: deployment grant"]
    A -->|SCCM_HasEffectiveAccess| S["Alice's calculated SCCM access"]
    S -->|SCCM_DeployApplication| D["Client1: SCCM_ClientDevice"]
    linkStyle 5,6 stroke:#237a3b,stroke-width:3px
```

Solid arrows are traversable. Green marks Alice's selected execution path. Requiring an individual SCCM record would hide her
path. Starting the combined path at the Authors record would make deployment
appear reachable by Bob through his membership. Starting at Alice preserves
her real access, and showing both group grants in Composition lets a reviewer
see which memberships or grants to change. Check for alternate grants before
concluding that removing either contribution ends the path.

See the [SCCM effective access example](../edges/SCCM_HasEffectiveAccess.md#considered-alternative-require-an-sccm_adminuser-entry-hop).

### A partial permission is not automatically a complete action

**Problem:** Bob may deploy an existing fixed application without being able to
choose its code. That permission alone does not establish arbitrary execution.

**Selected approach:** Define the action in plain language and check all
permissions and conditions needed for that action. A partial permission can
still be useful supporting evidence or part of another verified route.

```mermaid
flowchart LR
    B["Bob: user"] -.->|"Can deploy fixed application: evidence"| P["Fixed application"]
    B -->|"Arbitrary chosen-code execution: rejected"| C["Client1: resource"]
    linkStyle 1 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Alternative:** A separately verified ability to change the application or
otherwise supply code may complete a route. Whether it does depends on the
technology and the execution conditions; do not assume either outcome.
**Evidence and checks:** Test the partial permission alone and each claimed
complete combination, including target, execution identity and trigger.

### Separate access held now from access that can be obtained

**Problem:** Alice can change a role but does not yet hold the role's resulting
permissions. Treating her as already holding them conceals an intermediate
action and may suggest the wrong remediation.

**Selected approach:** Show the supported steps needed to obtain access and
distinguish them from access currently held. A role change is useful only when
the actor can actually arrange and use the resulting assignment and all other
conditions are met.

```mermaid
flowchart LR
    A["Alice: user"] -->|"Can change role"| R["Role: resource"]
    R -->|"Further verified steps and conditions"| C["Client1: resource"]
```

The second arrow is a conceptual placeholder for separately established steps,
not a claim that role modification automatically grants access. If the graph
cannot represent those steps safely, do not draw that complete path.

**Rejected alternative:** A direct currently-held-access relationship based
only on the ability to edit a role skips the necessary changes and may assert
access Alice cannot obtain.

```mermaid
flowchart LR
    A["Alice: user"] -->|"Already has access: rejected"| C["Client1: resource"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:3px
```

**Evidence and checks:** Verify who can modify the role, which changes are
possible, which assignment can be used, and whether the changed authority can
reach the target. Test cases in which one of those steps is missing.

### Independently removable grants need separate identities

**Problem:** Alice and Bob can each have a separate grant with the same role,
collections and security scopes. Merging those grants into one node makes
independent changes look shared and obscures which source record to change.

**Decision:** Preserve the identity and owner of each independently removable
source grant. Matching permission contents do not make two grants the same
grant. When grants are represented as nodes, keep separate assignment nodes
for different owners. They may reference the same role, collection and scope
nodes. This principle does not require every collector to introduce grant nodes;
an alternative representation must preserve the same ownership and independent
remediation information.

**Example:** Alice and Bob each hold an Author role assignment over the Servers
collection and Production Objects scope. These are illustrative product roles
and boundaries. Each assignment is independently removable; neither assignment
alone establishes a complete chosen-code execution capability.

**Composition and remediation**

```mermaid
flowchart LR
    A["Alice: grant owner"] -.->|"Owns source grant"| GA["Alice's assignment"]
    B["Bob: grant owner"] -.->|"Owns source grant"| GB["Bob's assignment"]
    GA -.->|"Assigned role"| R["Author: role"]
    GB -.->|"Assigned role"| R
    GA -.->|"Assigned collection"| C["Servers: collection"]
    GB -.->|"Assigned collection"| C
    GA -.->|"Assigned scope"| S["Production Objects: scope"]
    GB -.->|"Assigned scope"| S
    linkStyle 0,4,6 stroke:#1565c0,color:#1565c0,stroke-width:3px
```

All dotted connections are informational support. Blue highlights Alice's
grant associations to review for remediation; Bob's associations remain
independent. Labels are descriptive placeholders, not approved graph kinds.
Removing Alice's grant does not remove Bob's. Changing a shared role definition
can affect both, where the product permits that change; distinguish that action
from removing one assignment.

**One role assigned over two different scopes.** In this SCCM example Alice
has Application Author over Production Apps only. Bob has the same role over
Test Apps only. Both assignments reference the Servers collection.

```mermaid
flowchart LR
    A["Alice: SCCM_AdminUser"] -. SCCM_HasAssignment .-> GA["Alice's grant: SCCM_RoleAssignment"]
    B["Bob: SCCM_AdminUser"] -. SCCM_HasAssignment .-> GB["Bob's grant: SCCM_RoleAssignment"]
    GA -. SCCM_Contains .-> R["Application Author: SCCM_SecurityRole"]
    GB -. SCCM_Contains .-> R
    GA -. SCCM_Contains .-> P["Production Apps: SCCM_SecurityScope"]
    GB -. SCCM_Contains .-> T["Test Apps: SCCM_SecurityScope"]
    GA -. SCCM_Contains .-> C["Servers: SCCM_Collection"]
    GB -. SCCM_Contains .-> C
    linkStyle 0,4 stroke:#1565c0,color:#1565c0,stroke-width:3px
```

To find who holds Author on Production Apps, start at each person's assignment
and read its role and scope together. Only Alice's grant references Production
Apps. The blue links identify her grant and the scope association to review.
Removing her grant leaves Bob's Test Apps grant and the single shared role
definition intact. [Selected SCCM assignment layout](2026-12-08-permission-edge-review.md#selected-role-assignment-nodes)

**Rejected alternative: merge identical grants across owners**

```mermaid
flowchart LR
    A["Alice: grant owner"] -.->|"Rejected shared ownership"| G["One merged assignment"]
    B["Bob: grant owner"] -.->|"Rejected shared ownership"| G
    G -.->|"Shared assignment boundary"| C["Servers: collection"]
    linkStyle 0,1,2 stroke:#c62828,color:#c62828,stroke-width:3px
```

The red dotted connections show the rejected representation. Removing the
merged node or its collection association would appear to change both grants.
A shared permission template can be valid when each owner's separate assignment
is retained elsewhere; it cannot replace those independently removable grants.

**Share evidence of the same grant:** If Alice and Bob inherit one grant owned
by Operations, their calculated access can reference that one original group
grant. Do not copy it per inheriting user. Removing that source grant can affect
both users; removing Alice's membership affects only the routes using that
membership. Check other memberships and grants before claiming access is gone.

**Evidence and checks:** Follow the source system's actual assignment ownership
and grouping rules. Include the owner in assignment identity; do not invent a
native assignment identifier or collapse distinct grants merely because their
contents match. Check two owners with identical grants, removal of either grant,
a change to one grant's boundary, a shared role-definition change, and multiple
users inheriting one group grant. Verify withdrawal of obsolete evidence under
the actual import behavior. These are required future checks, not reported test
results. The SCCM-specific decision and diagrams are recorded in the
[effective-access edge documentation](../edges/SCCM_HasEffectiveAccess.md#assignment-ownership).

### Preserve independent routes and explain remediation

**Problem:** Alice can reach Client1 through either a group grant or a direct
grant. Removing the group grant breaks one route, but the direct grant remains.

**Selected approach:** Preserve enough supporting evidence to explain each
independently sufficient route. A single displayed action may summarize several
routes if its explanation retains those distinctions. Reassess all remaining
routes before claiming that a change removes access.

```mermaid
flowchart LR
    A["Alice: user"] -->|"MemberOf"| G["Operations: group"]
    G -.->|"Group grant: route one"| C["Client1: resource"]
    A -.->|"Direct grant: route two"| C
    A -->|"Has calculated access"| S["Alice's calculated access"]
    S -->|"Complete action"| C
```

**Rejected alternative:** Reporting that removal of the group grant eliminates
access ignores the independent direct grant. **Evidence and checks:** Confirm
each route separately; remove one in a representative test and verify whether
the other still supports the action. Document what remediation does and does
not establish about earlier activity.

**Where the explanation belongs.** Consider two people who can each deploy
their chosen application to Servers. In the selected SCCM design, Alice and
Bob may share a calculated result when their complete access matches in the
same hierarchy, including execution rights, timing, and material conditions.
Assume each has a separate qualifying grant and every Servers member qualifies.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Shared calculated access: SCCM_AdminScope"]
    B["Bob: User"] -->|SCCM_HasEffectiveAccess| S
    S -->|SCCM_DeployApplication| C["Servers: SCCM_Collection"]
    linkStyle 0,1,2 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

| Operator's question | What the design should explain |
|---|---|
| Why does Alice enter this result? | The `SCCM_HasEffectiveAccess` Composition shows the memberships, administrator records and assignments that establish Alice's entry. Keep Bob's proof separately identifiable. Check that removing Alice's only qualifying grant withdraws her entry and preserves Bob's. |
| Why does this action reach this target? | The action's Composition shows its supporting relationships. Its edge panel explains each independently sufficient route, including the application, target, execution conditions and remediation. |

For example, Payroll and Inventory can independently support one
`SCCM_HijackDeployedApplication` edge to Client1. If Payroll's scheduled run
disappears, remove Payroll's explanation. Retain the edge while Inventory's
own permissions, target and scheduled operation still qualify. See the
[shared-result Composition diagram](../edges/SCCM_HasEffectiveAccess.md#case-actors-share-an-identical-complete-result)
and [two-application example](2026-12-08-permission-edge-review.md#evidence-that-stays-paired).

### State the acting identity, destination and conditions

**Problem:** A connection labelled Execute can hide whether code runs as a
system account or as a signed-in user, which machine or user is affected, and
whether a future event must happen. Those differences change what the path
means and whether it is usable.

**Decision.** Establish the acting identity, execution identity, destination,
timing and trigger for each route. If an action depends on an unconfirmed
non-default condition or still requires another person's approval, the action
must be non-traversable. Show a conditional relationship only when the evidence
establishes what the actor can already do and identifies the outstanding
condition. If the evidence cannot establish even that much, report what is
unknown. Document any accepted default assumptions for the particular technology.

**Example.** Alice can author her own script and run scripts on Servers.
Hierarchy policy requires someone else to approve her changed code. Approval
is outstanding. Bob can run a fixed approved script but cannot choose its code.
Only Alice qualifies for the informational relationship shown here.

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S["Alice's calculated access: SCCM_AdminScope"]
    S -. SCCM_RunScriptWithApproval .-> C["Servers: SCCM_Collection"]
    C -->|SCCM_HasMember| D["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

The green path ends at Alice's calculated access. Client1's verified membership
cannot carry Alice across the dotted approval relationship. Test Alice with
approval outstanding and Bob with fixed-code rights only. Also test missing
evidence for a required non-default setting. A note in the edge panel cannot
stop traversal of a solid arrow. [SCCM approval-dependent script example](../edges/SCCM_RunScriptWithApproval.md#example-and-rule)

### Resolve names before joining identities

Two sources may use the same display name for different accounts or devices.
A mistaken match can give one account another account's permissions. Resolve
the identity within the domain, host, tenant or hierarchy that issued it.

| Available evidence | How to use it |
|---|---|
| A source ID unique within a known boundary | Use the ID together with that boundary wherever the same ID could recur elsewhere. |
| A name that resolves to one verified ID in the correct boundary | Use the resolved ID and preserve the original name as evidence for the match. |
| No ID, but the product guarantees that names are unique in that boundary | Use the qualified name. Check for duplicates where possible and record the basis for the match. |
| A partial search returns one candidate, or several plausible matches remain | Keep the original observation and any best-effort candidate information. Record where the collector looked and why the match remains uncertain. Withhold traversal that depends on selecting a candidate. Preserve routes with independent proof. |

**Worked check.** Alice has a proven SCCM deployment route to the SCCM client
named Client1. Two AD computer records could represent that device. Keep the
deployment path to the SCCM client and report the unresolved AD match. If later
evidence identifies one computer uniquely, draw the verified `SCCM_SameHostAs`
relationship to that computer only. Also test a partial search that returns
just one of the two records. [SCCM identity checks](2026-12-08-permission-edge-review.md#windows-identity-and-supporting-relationships)

### Distinguish missing evidence from confirmed lack of access

**Problem:** If collecting a group membership fails, an empty result does not
prove that the user belongs to no groups. Silently treating failure as a clean
negative can hide a real path.

**Selected approach:** Keep verified absence, an explicit denial, and unknown
or incomplete evidence distinct. Withhold a relationship when the available
evidence does not justify it, and make the collection gap visible to the user.
An omitted path alone does not prove an actor lacks access.

```mermaid
flowchart LR
    A["Alice: user"] -.->|"Membership collection failed"| G["Possible group"]
    N["Access unknown: no unsupported action path<br/>(annotation, not a graph node)"]
```

**Rejected alternative:** Showing no path and reporting a confirmed lack of
access after a failed read. **Evidence and checks:** Test successful empty
results separately from failed, partial and unresolved results; check that the
user can tell when the graph is incomplete.

### Explain snapshots, changes and later imports

**Problem:** Permissions and membership can change after collection. Separate
uploads may also represent different times, and stale data can retain a path
that has been removed in the source system or join facts that never coexisted.

**Selected approach:** State the collection time, freshness and known coverage
needed to interpret each result. For each implementation, establish how a
complete later collection withdraws obsolete relationships, how partial or
failed collection is handled, and how data from different times is combined.
Do not assume the receiving graph automatically performs any of those tasks.
The shared-group rule additionally protects against a later membership import
creating an unsupported path; it does not make a stale permission current.

```mermaid
flowchart LR
    T1["Earlier collection: grant exists"] --> G["Graph snapshot"]
    T2["Later collection: grant removed"] -.->|"Withdrawal behavior must be verified"| G
    M["Later membership import"] -.->|"Must not create an unsupported shared path"| G
```

The arrows describe information flow, not approved attack relationships.
**Rejected alternative:** Assume that uploading a later result automatically
removes all obsolete access, or that a partial failure proves deletion.
**Evidence and checks:** Test removal, deletion, partial collection, later
membership imports, and facts collected at different times against the actual
import and storage behavior. Record unresolved limits for users.

### Check expected access independently of the displayed graph

**Problem:** A diagram or query can look convincing while a different path in
the complete graph gives Bob an action he should not have.

**Selected approach:** Before comparing graph layouts, independently list
representative actors, actions, targets, conditions and expected outcomes based
on verified technology behavior. Then examine all traversable paths against
those expectations, including paths created by combining imports. Include both
expected paths and paths that must not exist.

```mermaid
flowchart LR
    E["Independent expected outcomes"] --> V["Compare outcomes with reachable paths"]
    G["Complete graph and imported memberships"] --> V
    V --> R["Explain supported and unexpected paths"]
```

This diagram shows a verification process, not graph nodes or relationships.
**Rejected alternative:** Use the graph itself as the only source of expected
results; that repeats the same mistaken assumption instead of testing it.
**Evidence and checks:** Include allowed and denied actors, partial and combined
permissions, resource-boundary exceptions, missing evidence, shared nodes and
later imports. Test the actual graph and traversal rules used by the product.
