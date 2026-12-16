# SCCM_RunStatusFilter

Status: proposed name and rules for discussion, December 16, 2026. The collector
does not emit this kind. No code or schema change is approved by this draft.

| Source kind | Relationship kind | Destination kind |
|---|---|---|
| SCCM_AdminScope | SCCM_RunStatusFilter | Computer |

Proposed traversable execution action ending at the actual executing site-server
Computer. No SCCM client, client-device destination or device deployment is required.

## Example and rule

- Alice holds a custom SCCM Site Status Manager role containing the demonstrated
  Site Read and Manage Status Filters operations.
- That assignment covers the site's Default security scope and an empty Servers
  device collection. It is an SCCM role assignment, not an AD group.
- PS1's executing site server is PS1-PSS. Alice can supply a rule command and
  arrange a status message matching the rule.
- Bob has only Site Read and Modify, without Manage Status Filters.

**Rule:** connect Alice's AdminScope to PS1-PSS when her site-object authority,
chosen command and usable matching event establish execution there. Her empty
device collection does not prevent this site action, and it does not identify
the execution destination.

The saved PS1 experiment demonstrated restricted-account rule creation and
triggering, with a SYSTEM marker on PS1-PSS. Alice, Bob and their named role are
illustrative; the permission and scope boundaries have saved lab evidence.
Do not assume every provider, database or site server in the hierarchy executes
the command. Record the actual site, executing computer, command control,
matching-event mechanism and paired assignments in the edge entity panel.

Creating a rule is not proof that its command will run. Require a supported
usable event and conditions under which the rule processes it. The name does
not promise immediate execution or claim a client deployment exists.

## Proposed paths

```mermaid
flowchart LR
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_RunStatusFilter| H["PS1-PSS: Computer"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
```

## Composition and remediation

```mermaid
flowchart TB
    A["Alice: User"] -->|SCCM_HasEffectiveAccess| S[SCCM_AdminScope]
    S -->|SCCM_RunStatusFilter| H["PS1-PSS: Computer"]
    A -->|SCCM_IsMappedTo| AU[SCCM_AdminUser]
    AU -. "SCCM_IsAssigned: Default; empty Servers" .-> R["Site Status Manager: SCCM_SecurityRole"]
    AU -. SCCM_IsAssigned .-> C["Servers: SCCM_Collection; empty"]
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 3,4 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

Legend:

- Solid arrows are traversable; green identifies the selected attack path.
- Dotted arrows are informational assignments; blue identifies assignments to review for remediation.
- SCCM_IsMappedTo is supporting mapping, not a required entry hop.

Unmodeled supporting facts:

- The granting operation applies to the actual PS1 site object through its own scope.
- The controlled rule's command and matching-event mechanism are usable on PS1-PSS.
- The host match identifies the executing site server, not merely the queried provider.

Add verified membership chains when the assignment is inherited. Rule commands,
status events and scope annotations are evidence, not new graph node kinds.

## Rejected alternative: reach clients through the assigned collection

The site action runs its command on the site server. It does not execute on
every device merely because that device appears in an assigned collection.
In this example the assigned collection is empty, which must not hide the real
site-server route either.

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|"SCCM_RunStatusFilter: rejected destination"| C["A device collection: SCCM_Collection"]
    C -->|SCCM_HasMember| C1["Client1: SCCM_ClientDevice"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red marks the rejected connection. Any later action from the site server to a
database or provider host needs separately established host/account authority.

## Considered alternative: retain the earlier generic execution name

The earlier SYSTEM-execution category can describe the result, but hides the
status-filter mechanism. The recommended method-specific name makes the cause
visible in the attack path while the panel explains the permissions and event.

```mermaid
flowchart LR
    S[SCCM_AdminScope] -->|"SCCM_ExecuteAsSystemOnDemand: earlier name, not selected here"| H["PS1-PSS: Computer"]
    linkStyle 0 stroke:#c62828,color:#c62828,stroke-width:3px
```

Red identifies the naming alternative not proposed for output; its underlying
execution result is valid. DeployStatusFilter or HijackDeployedStatusFilter
would imply deployment semantics this method does not require.

## Before drawing the path

- Establish Manage Status Filters on the site's actual object scope. Broad Read from another scope cannot widen this operation.
- Establish chosen-command control and a supported way to create or change the applicable rule.
- Establish a usable matching status event. Do not assume an arbitrary historical message will occur again.
- Establish that the rule runs a program and can process the chosen event, including relevant rule order and suppression conditions.
- Identify the actual executing site server and verify its Computer identity. Do not substitute an arbitrary SMS Provider or all hierarchy servers.
- Retain evidence and alternatives separately; do not assume a device client or a particular device collection supplies site authority.

Site Read plus Manage Status Filters is a demonstrated sufficient combination,
not a proved universal minimum. The saved Manage Status Filters-only console
lookup failed before the provider operation; it does not prove direct-provider
Read is mandatory. Rule creation and a caller-raised matching event were tested;
other existing-rule or event variations need their own verification.

**Remediation:** remove or restrict the assignment granting Manage Status Filters
over the site, or replace a contributing built-in role. Deleting the current rule
alone does not remove authority to create another; check independent routes too.

## Evidence and checks still required

- [Saved site-server and scope results](../research/sccm-execution-permissions.md#what-reached-the-site-server-database-and-providers).
- [Status-filter experiment](../../tests/integration/permissions/status_filters.ps1).
- [Microsoft status-filter rules and site-server commands](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/use-status-system).
- [Microsoft New-CMStatusFilterRule](https://learn.microsoft.com/en-us/powershell/module/configurationmanager/new-cmstatusfilterrule?view=sccm-ps).
- [Selected permission-edge design](../proposals/2026-12-08-permission-edge-review.md).

Before implementation, verify sufficient/insufficient operations, wrong scope
with separate broad Read, empty collections, absent clients, usable/unusable
events, rule processing and the correct host in distributed or active/passive
arrangements. Inspect the actual panel, Composition and withdrawal on reimport.
No new live experiment was run for this draft. The proposed name, final evidence
fields, source-read requirements and schema still need review.
