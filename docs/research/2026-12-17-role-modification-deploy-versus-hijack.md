# Role modification: deployment and hijack have different target boundaries

Status: live mayyhem.com lab result, December 17, 2026. This is research evidence
for the permission-edge design, not a collector or schema implementation.

**Finding:** a fresh account used Security Roles Read/Modify to expand its own
custom role, changed code in an existing deployment outside its assigned
collection, and obtained SYSTEM execution through that deployment. The same
account was denied a fresh deployment to that target collection and was denied
widening its own assignment to include the collection. A second fresh account
assigned the target collection could create the same deployment request.

The initial editing permission can therefore be identical while the usable
deployment and hijack targets differ. Do not remove the hijack consequence
merely because role editing can add deployment operations to a role definition.

## The question and the controlled comparison

The owner asked whether SCCM_ModifyRoleAndHijack would ever describe a path not
covered by SCCM_ModifyRoleAndDeploy. These are now selected design names, pending implementation and schema review. The experiment
tests the target-boundary distinction rather than approving either name.

Both accounts started with one temporary custom role containing Security Roles
Read and Modify: object type 27, operation mask 3. Neither initially changed the
program command. Each account then replaced its own role's operations with the
full operation list read from the lab's Full Administrator definition. This was
a change to a temporary custom role, not to the built-in role or its assignments.

| Condition | Outside account | Inside account |
|---|---|---|
| Assigned device collection | Empty temporary collection PS1000BB | Target collection PS1000BA, containing only PS1-DEV |
| Assigned object scope | Isolated scope PS100048 | Same isolated scope |
| Initial custom-role operations | Security Roles Read/Modify only | Same |
| Added custom-role operations | Complete captured Full Administrator operation list | Same |
| Edit existing deployed program after refresh | Accepted | Accepted |
| Create fresh deployment to PS1000BA | Denied: no permission to read the target SMS_Collection | Accepted: PS120024 |
| Replace own assignment with PS1000BA | Denied: updated administrator cannot have more permission than current user | Accepted; already the assigned boundary |
| Changed identity marker executes on PS1-DEV | SYSTEM | SYSTEM |

The isolated object scope contained the temporary package. Its existing
administrator-prepared deployment targeted PS1000BA, with a repeating two-minute
schedule and AlwaysRerunProgram configured before the restricted tests. Package
PS100035 and its original deployment PS120023 were temporary research objects.

## What the outside path means

```mermaid
flowchart TB
    A["Fresh actor: User"] -->|SCCM_HasEffectiveAccess| S["Current authority: SCCM_AdminScope"]
    S -->|"SCCM_ModifyRoleAndHijack"| D["PS1-DEV: SCCM_ClientDevice"]
    S -->|"REJECTED: SCCM_ModifyRoleAndDeploy to this collection"| T["PS1000BA: SCCM_Collection"]
    T -->|SCCM_HasMember| D
    A -->|SCCM_IsMappedTo| AU["Temporary SCCM_AdminUser"]
    AU -. "SCCM_HasAssignment" .-> G["Own source grant: SCCM_RoleAssignment"]
    G -. "SCCM_Contains" .-> R["Own editable custom role: SCCM_SecurityRole"]
    G -. "SCCM_Contains" .-> E["PS1000BB: SCCM_Collection; empty"]
    G -. "SCCM_Contains" .-> SC["PS100048: SCCM_SecurityScope"]
    A -. "SCCM_ModifyRole" .-> R
    linkStyle 0,1 stroke:#237a3b,color:#237a3b,stroke-width:3px
    linkStyle 2 stroke:#c62828,color:#c62828,stroke-width:3px
    linkStyle 5,7,8 stroke:#1565c0,color:#1565c0,stroke-width:2px
```

- Solid green arrows highlight the demonstrated calculated route.
- The red deployment connection is a rejected comparison, not an emitted edge.
- Dotted arrows are informational supporting relationships.
- Blue identifies the source grant associations to review for remediation.
- Selected consequence names do not register new kinds or approve schema edits.

Unmodeled supporting facts include the exact program command, existing deployment
and recurring schedule, package object-scope association, permission changes,
refresh step, provider denials and independently read SYSTEM marker. The package
and deployment are not introduced as graph node kinds by this diagram.

Restrict the actor's ability to modify usable custom roles, its relevant source
grant or object scope, or the affected deployment/code to break this route.
An empty assigned collection alone did not prevent the demonstrated hijack.
Check other source grants and surviving deployments before claiming access is gone.

## What ran and how it was observed

The [operator script](../../tests/integration/permissions/role_modification_routes.ps1)
uses the existing Lab.psm1 and execution_helpers.ps1 research helpers. It creates
fresh AD accounts and SCCM administrator records, temporary roles and collections,
an isolated object scope, and one content-free marker package. The marker writes
only a unique nonce and the actual Windows identity to a temporary text file on
PS1-DEV. There are no installation files, restarts or operating-system configuration changes.

The setup administrator first established successful original execution. The
restricted actors performed the tested role, administrator, deployment and code
writes with their own explicit provider credentials. The new native advertisement
request copied schedule/flag fields from the working original; acceptance by the
inside account controls for a malformed outside request. Native provider details
are retained rather than treating a console lookup failure as a permission denial.

The observer accelerated ordinary machine-policy retrieval/evaluation on PS1-DEV
after each code edit. It did not call ExecuteProgram, issue a rerun notification,
change the recurring schedule or directly run the marker. The outside account
created no deployment. Its changed marker therefore came from the existing
scheduled deployment. The inside account had both old and new deployments;
its marker alone does not distinguish which one executed it.

This is **not a passive policy-delivery timing experiment**. It proves the
permission boundary and actual changed-code execution with accelerated policy
retrieval; it does not measure how long ordinary client polling would take.

### Permission refresh and evidence corrections

An initial diagnostic run used a fresh provider connection after editing the
role but did not resave the administrator assignment. It produced transient
denials, including a deployment denial for the inside control. Those denials
are not used as the collection-boundary proof.

In the retained successful repeat, each actor resaved exactly its own existing
role/collection/scope assignment using Administrative Users Modify obtained
through the role edit. This requested no additional collection or scope. The
script records that step and the saved assignments. It then repeated the native
deployment comparison. The observations show that a new connection alone was
insufficient in this setup; they do not establish the precise provider-cache
cause or prove that every environment requires this refresh method.

The initial role-list snapshots also omitted SCCM's lazy Operations property.
Their equality is metadata evidence, not full permission-definition proof.
The helper now explicitly retrieves each role before taking future snapshots.
The raw run records were preserved unchanged. A separate full-instance audit
compared all 15 original role names and operation lists with the retained
pre-existing baseline; all matched. The offline evidence checks use that audit
for permission-definition comparisons.

## Retained evidence and limits

| Artifact | Purpose |
|---|---|
| [Successful repeat](../../tests/integration/permissions/evidence/role-modification-routes-results.json) | Both fresh accounts, exact operation lists and assignments, native errors, marker nonces and SYSTEM identities |
| [Initial diagnostic](../../tests/integration/permissions/evidence/role-modification-routes-refresh-diagnostic.json) | Preserves the unsuccessful refresh/control setup without turning its denials into conclusions |
| [Independent original-role audit](../../tests/integration/permissions/evidence/role-modification-routes-original-roles.json) | Complete definitions of all 15 original roles match the earlier baseline |
| [Independent cleanup audit](../../tests/integration/permissions/evidence/role-modification-routes-cleanup.json) | Zero temporary server objects, AD/discovered users, client policies and marker files across both runs |
| [Offline evidence checks](../../tests/integration/permissions/role_modification_routes_evidence_test.py) | Require the actual counterexample, matching operation lists, working inside control and cleanup |

This focused repeat tested a classic package on SCCM client 5.00.9128.1007. It did
not repeat every application, baseline, task-sequence or Run Scripts mechanism,
nor enumerate every possible multi-step escalation from role editing. In
particular, a denied direct deployment does not prove no other infrastructure
attack path exists. The earlier
[execution-permission study](sccm-execution-permissions.md) supplies separate
evidence for other object-modification/deployment boundaries. The operator's
TaskSequence option has not been live-validated by this focused investigation.

No collector source, emitted graph behavior, schemas, shared repositories or
package dependencies changed. Research scripts use existing Microsoft console
components and the existing test tools; no new dependency was introduced.

## Reproduce or inspect the result

1. From ConfigManBearPig, inspect the script's help without starting collection:

   ```powershell
   Get-Help .\tests\integration\permissions\role_modification_routes.ps1 -Full
   ```

2. To repeat the live package comparison, use a new output directory and lab
   administrator credentials. This creates temporary lab objects and executes
   harmless identity markers on PS1-DEV; normal SCCM audit/history entries remain.

   ```powershell
   $credential = Get-Credential MAYYHEM\domainadmin
   .\tests\integration\permissions\role_modification_routes.ps1 `
       -Credential $credential `
       -OutputDirectory "$env:TEMP\cmbp-role-routes-repeat" `
       -Workload Package -ObservationSeconds 300
   ```

3. Inspect results.json and cleanup-journal.json in that directory. Expect the
   outside account's code edit and SYSTEM marker to succeed while its deployment
   and boundary expansion fail; the inside deployment must succeed. Both cases
   require complete cleanup. Resolve an unfinished journal before reusing a run.

4. Run the four new offline evidence checks and the existing 24 evidence checks
   in an isolated environment. They do not contact the lab. All 28 passed in this
   investigation. The four required collector regression files also passed
   (20 tests) with the sibling shared-library source supplied through PYTHONPATH.
   Repository-wide Ruff and source Mypy checks passed; the new Python file passed
   formatting, and the operator script passed PowerShell parsing/help inspection.

   A clean install using the locked published openhound-collector-common 0.1.4
   could not collect three of those regression files: it lacks graph.files and
   integration_testing.reports. The sibling checkout contains them. This is a
   pre-existing dependency/release gap; no dependency, lock or shared source was
   changed to make the checks pass. The isolated test environment was outside
   the repository. An explicit temporary test directory avoided an unrelated
   Windows permission problem in an older pytest temporary directory.

The full run journals remain under
`C:\Users\domainadmin\.tmp\cmbp-role-modification-routes-20261217` for recovery
and inspection. Retained evidence contains no passwords or credential objects.
