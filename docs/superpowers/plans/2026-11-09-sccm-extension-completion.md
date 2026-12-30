# SCCM extension completion plan

Agreed scope and review evidence, 2026-11-09. Tracking ticket:
[SCCM extension completion](../../../.tickets/task-complete-the-agreed-sccm-extension-scope-con-6f42.md).

This is the current completion plan. Where older ticket designs disagree with
the decisions below, this plan takes precedence for this effort. Inclusion means
agreed scope, not completed implementation. The owner has approved implementation,
which is underway. Current results and the approved optional-field corrections are
recorded in [the foundation change note](../../changes/2026-11-09-completion-foundation.md).
New graph schemas and finding definitions have not been changed.

## What completion means

An ordinary installation can collect the advertised SCCM data on Windows and
Linux through WSL, save usable results when some requested work fails, and clearly
report what is missing. Graph relationships must follow collected evidence.
Unread settings are unknown, not proof of safety or exposure. The README must
describe the behavior users actually receive.

The finished work includes custom-role permission analysis, client-push
configuration analysis, independent full/issues log-file switches, and SCCM
findings maintained in the separate `bhe-extensions` repository. Preserve built-in
role names and remediation through supporting assignments; use explicit execution
and delegation actions instead of the seven role-named attack shortcuts. No broad rewrite,
secret recovery, or OpenHound core change is included.

## First: correct the confirmed defects

These findings came from reading the major collection, authentication,
preprocessing, conversion, logging, and packaging paths, with small offline
reproductions. The review did not establish live Windows/WSL or BloodHound success.
Locations below identify functions rather than line numbers that will move.

| Finding and evidence | Required result and verification |
|---|---|
| **A missing target file can remove the target restriction.** `source.py:source` ignores a nonexistent computer file; an empty `allowed_targets` in `context.py` means unrestricted targets. Constructing the source with a missing path reproduced that empty restriction without network collection. | Reject missing, unreadable, or empty explicitly supplied target files before discovery or authentication. Test these cases, including a file combined with explicit computer arguments. Supplying no restriction remains an intentional supported choice. |
| **The declared dependency minimum permits an installation that cannot start.** `pyproject.toml` permits common library 0.1.4. The installed 0.1.4 lacks imported `clients.credential_guard`, `dlt.progress`, `collection.engine`, and `graph.files`; importing the CLI without a source-path override failed on `credential_guard`. | **Owner decision: use the local common-library checkout for all development, installation, and testing for now.** This is a final release task, not a blocker for the remaining work. Once the work is complete, prepare both repositories for the owner's review and push/release process. Publish a sufficient common version before releasing the collector that requires it, then update the collector's minimum and lock file and verify fresh published-package installs on both systems. No newer published version was verified during this review. |
| **An SMB error response can look like signing is not required.** `clients/smb.py:_parse_security_mode` checks packet length/signature but not successful NEGOTIATE status/body. A constructed SMB2 error packet returned `False`. | Validate the successful NEGOTIATE header and body before reading signing bits. Error, malformed, and unrelated replies produce unknown plus a useful diagnostic, never a relay path based on signing being disabled. Test real-shaped success and error packets. |
| **A SQL protection probe timeout can look like protection is Off.** Common library `clients/mssql.py:_classify_binding` treats a failed bogus-binding probe without an untrusted-domain marker as `Off`. A fake timeout outcome reproduced this. | Apply the shared-library proposal below. Failed probes must not establish `Off` or `Allowed`. Preserve independently collected SQL facts and mark the measurement incomplete. Test both probe positions and known conclusive authentication outcomes. |
| **An incomplete AdminService read can suppress WMI fallback.** `collectors/privileged.py:_collect` catches individual read failures and still marks the phase complete. A fake required-read exception produced no rows, marked AdminService complete, and made the WMI decision skip. | Track individual read outcomes; empty successful results differ from failure. Recover missing data through the existing fallback where possible, retain successful rows, and report any remaining missing work. A successfully recovered read must not leave the run falsely incomplete. |
| **Unexpected preprocessing/conversion failures can leave a successful status.** `transforms.py:_safe` delegates to common `safe_execute`, which logs genuine SQL errors and returns. A misspelled-column statement returned normally. `lookup.py:table_rows` also returns no rows on failure; a missing required prepared table reproduced this. | Opt into propagation of genuine SQL errors. Distinguish optional raw tables that were never collected from required prepared tables that should exist. Save usable output where possible, identify failed work, and return nonzero for an unexpectedly incomplete requested result. Cover standalone stages and `--run-all`. |
| **Multiple SQL instances can be reduced to the first instance.** `collectors/mssql.py` chooses the first matching SPN and defaults to port 1433; a two-port fixture checked only the first. Registry settings/service-state helpers also take the first answer, and the AD SPN-holder lookup chooses one account. | Collect independent instance/port/account/protection facts for SCCM site SQL topology. Test named instances, nondefault ports, multiple instances/accounts on one host, and conflicting or missing evidence. Do not apply one instance's settings to another. See [SQL instance testing](../../../.tickets/task-test-different-port-named-instance-ope-1172.md). |

The SMB requirement is supported by Microsoft's [successful NEGOTIATE response
rules](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363)
and [SMB2 error response structure](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa).

For incomplete runs, continue independent reachable work and requested later
stages when their inputs are usable. Save raw data and usable graphs, then return
nonzero with an explanation of what remains missing. Intentional exclusions and
expected ordinary-user access limits are not failures by themselves. Keep the
existing stop-after-one-rejected-credential behavior. Reuse common
`OperationResult`, `TargetResult`, and `RunResult` where applicable rather than
inventing a second set of completion records.

## Shared-library proposal: approved

Repository: `C:\Users\domainadmin\openhound-collector-common`.
This is a proposal for three bounded changes, with their tests and documentation.
The owner approved this proposal and instructed implementation to begin after
selecting the local common-library copy for development. The approval covers
these changes, their tests, and documentation. No OpenHound core edits are proposed.

1. **Do not classify SQL EPA from an inconclusive probe.** In
   `clients/mssql.py`, require a recognized completed authentication result before
   selecting `Off` or `Allowed`. A timeout, transport error, or unrecognized
   response from either required probe raises `EPAPrereqError` with a non-secret
   explanation of which measurement failed. Retain the existing meaning of
   conclusive `Off`, `Allowed`, `Required`, and the documented ambiguous result;
   explicitly test which completed login-failure responses count as evidence.
   CMBP handles this as unknown/incomplete while retaining independent SQL facts.
2. **Allow callers to fail on genuine preprocessing errors.** Add an optional
   keyword argument, proposed as `raise_on_error=False`, to
   `dlt/duckdb_safe.py:safe_execute`. Its default preserves other callers' current
   behavior. An opting-in caller receives the original non-missing-table DuckDB
   error after it is logged. Missing source tables retain their existing handling;
   `expected_miss` remains a logging classification, not proof that every absent
   table is acceptable. CMBP separately checks that required prepared tables
   exist and handles any missing requested result through its final status.
3. **Allow full and issues log files to be disabled independently.** Add optional
   `write_full=True` and `write_issues=True` arguments to
   `logging/files.py:RunFileLogs`. Defaults preserve existing consumers. Disabled
   full logging creates neither its file nor its private spool and registers no
   full-log completion callbacks. Disabled issues logging writes no issues file
   but still counts warnings/errors through a counting-only handler. Preserve
   the current counts exposed to callers, redaction, cleanup, and repeated-close
   behavior. `owned_log_paths` lists only enabled file outputs. CMBP supplies the
   CLI choices; log-file choices never change failure status or console choices.

These belong in the common library because SQL probing, SQL error handling, and
the run-owned file handlers already live there and are also used by the MSSQL
collector. Copying them into CMBP would create two implementations to maintain.
Changing SQL-error handling for every consumer by default would impose an
unnecessary behavior change. Attaching and then muting file handlers would still
create unwanted files or spools. Treating probe failure as protection being Off
would create an unsupported attack path.

No new dependency is proposed. The EPA correction intentionally affects all
consumers; validate the MSSQL collector's relevant protection checks as well as
CMBP. The other two changes preserve default behavior. Use the local common-library
checkout for all work and checks now, including Windows and WSL installation
checks. Record the local revision and any uncommitted changes used; do not rely on
the older published package or require publication before development continues.
Use an external development environment and a local dependency override; do not
ship a sibling-directory requirement in the published collector.

After the work is complete, run each repository's required checks and prepare both
for the owner's review and push/release process. Publish the sufficient common
version before the collector release that requires it; then update CMBP's minimum
and lock file and verify installs without local overrides. Local-copy checks do
not prove a published installation works. The owner performs commit, push, and
release actions; no automatic staging, commits, or pushes are authorized.

## Shared SQL discovery: approved on 2026-11-10

The owner approved extracting strict SQL address/SPN parsing and specific-instance
Browser resolution into common, updating both collectors, and correcting account
evidence loss, unread encryption values and Browser protocol handling. Each
extension retains its graph identifiers and product-specific decisions. No new
dependency or schema is approved or needed. See
[the SQL instance implementation record](../../changes/2026-11-10-sql-instance-evidence.md).

The owner approved retaining port 1433 as an explained low-privilege fallback.
Explicit SCCM settings and its site-server registry mapping take precedence;
matching-instance ports come next, followed by an inferred only observed static
SQL listener. Static status must be established by collected settings, and that
listener must answer the SQL probe. Both guesses are labelled and omitted when
possible edges are disabled. This supersedes the provisional explicit-port-only
proposal; it does not authorize schema or graph-ID changes. The SQL work is now
implemented and ready for owner review: the final Windows/WSL guide checks,
local-wheel installs and live named-instance/site-mapping checks passed.
Publishing and consumer dependency minimums remain release work.

The owner additionally approved trying TCP 1433 once per host when an instance's
port cannot be resolved. The candidate stays anonymous until SQL itself confirms
its name; otherwise original registrations remain unresolved and independent
measurements stay with the answering endpoint. Shared support and both consumers
passed Windows and WSL checks, including real matching/different-name SQL reads
through SOCKS. This adds no graph kind or identifier rule.

## Included SCCM capabilities

| Work | What to build | Success evidence |
|---|---|---|
| **Custom-role permissions** ([individual permissions](../../../.tickets/feature-individual-permissions-port-from-powershell-Ope-rhzx.md), related [administrator assignment](../../../.tickets/task-sccm-edge-composition-property-admin-user-assignallpermissions-ga-ope-a214.md)) | Read actual operations and retain each role's collection/security-scope assignment. Establish device code execution and authority to grant unrestricted SCCM administration only from sufficient permission combinations. Use explicit actions instead of the seven role-named attack shortcuts, retaining role names and remediation through supporting assignments. Calculate combinations in preprocessing and emit the agreed relationships during conversion. | Positive/negative cases, modified custom roles, split assignments, restricted collections, and unavailable evidence. Run Script permission for already-approved scripts alone does not prove arbitrary new code execution. Review exact permission combinations, relationship names/endpoints, evidence, and schema before implementation. |
| **Client-push settings** ([client push](../../../.tickets/feature-client-push-installation-issues-cred-1-elevate-1-Ope-0t3h.md)) | Read actual relevant configuration and configured account identities; derive only paths whose prerequisites are established. This is configuration analysis, without password recovery, triggering installation, or coercing authentication. | Positive/negative configurations and unavailable settings. At least Read-Only Analyst privileges or local administrator access to a site server is needed to check the setting in this scope. Leave a path out until settings are checked; record unassessed rather than disabled. Verify actual API/registry fields and graph design before implementation; old ticket field names and placeholder edges are not an approved contract. |
| **SCCM findings in `bhe-extensions`** | Review the drafts in `edges/`; put final SCCM-owned definitions in a separate checkout of `SpecterOps/bhe-extensions`, following that repository's format. Include findings for approved new relationships when ready. SQL/AD relationships may supply evidence but SQL/AD-owned findings are out of scope. | Import definitions into the lab BloodHound and show actual positive and negative finding generation. A successful selector query or membership alone is insufficient. Confirm repository access/layout and lab test setup first. The ignored local drafts are references, not registered findings; do not blindly publish or delete them. |
| **Log-file convenience** ([independent logs](../../../.tickets/task-add-no-diagnostics-log-no-collect-log-to-suppress-on-disk-logs-in-ope-00df.md)) | Independent switches to disable full and issues files, with both enabled by default. Suggested CLI names are `--no-full-log` and `--no-issues-log`, matching today's file names. Existing `--silent` remains a console choice. | All four file-choice combinations, composed with console silence. Disabled outputs leave no file/spool; visible counts and final status remain correct. Update help and README. Shared implementation requires proposal approval. |
| **Truthful supported options** ([unused safety flag](../../../.tickets/feature-implement-enable-bad-opsec-gating-Ope-emhc.md), [DHCP](../../../.tickets/feature-dhcp-collection-and-pxe-credential-theft-chain-cred-1-Ope-o6bh.md)) | Remove inactive `--enable-bad-opsec` and `--show-cleartext-passwords` options and their unused settings. Remove DHCP from supported method choices and reject it before collection. Remove stale advertising of deferred functionality. | Help, environment/config handling, invalid-method errors, and ordinary commands agree with the code. No compatibility shim or replacement secret-recovery feature is required. |

The [permission-edge design and documentation](../../proposals/2026-11-20-sccm-permission-edges.md)
records the agreed execution names, traversal assumptions, role modification and
delegation semantics, group combinations, and verified Windows-principal entry
into SCCM_AdminScope. Built-in and custom grants use the same explicit actions
from calculated AdminScope results. The seven role-named attack shortcuts are
replaced, while SCCM_HasFullControl retains its distinct already-held meaning.
Use SCCM_HasFullControl to summarize verified unrestricted administration at
the affected sites. Omit individual methods supported only by that broad grant,
retain their checked evidence, and keep independently granted restricted routes
that would survive its removal. Restricted Full Administrator assignments do not
qualify merely because of the role name. Validate summarized reachability and
update dependent findings and searches to understand it.
Use the same short application action names for SYSTEM and user execution,
stating initial rights prominently in each route's explanation. Preserve each
identity's conditions separately and assess settings the actor can change,
rechecking execution after the change instead of assuming the current setting
limits achievable rights.
The selected Deploy/HijackDeployed names cover applications, baselines, classic
packages and task sequences. Run Scripts uses the selected SCCM_RunScript and
separate non-traversable SCCM_RunScriptWithApproval names. The latter requires
chosen-code control and execution rights, with another approver's approval as the
only missing step; Run-only fixed-script access is excluded from both kinds.
SCCM_RunStatusFilter is selected for execution on the actual executing
site-server Computer, without requiring an SCCM client. The design's
[execution coverage review](../../proposals/2026-12-08-permission-edge-review.md#coverage-of-deployment-and-other-execution-methods)
also identifies unassessed console-extension, third-party-update and other
surfaces; those follow-up candidates are not newly approved collector features.
The owner requested that follow-up work be captured in
[Assess remaining SCCM execution surfaces](../../../.tickets/research-assess-remaining-sccm-execution-surfaces-con-8d07.md).
The active review now has separate definitions for the selected
[SCCM_RunScript](../../edges/SCCM_RunScript.md) and
[SCCM_RunScriptWithApproval](../../edges/SCCM_RunScriptWithApproval.md), plus the
selected [SCCM_RunStatusFilter](../../edges/SCCM_RunStatusFilter.md).
Remaining route verification, source-read, evidence and schema checks still need review.
The selected [SCCM_DeployApplication](../../edges/SCCM_DeployApplication.md),
[SCCM_DeployBaseline](../../edges/SCCM_DeployBaseline.md),
[SCCM_DeployPackage](../../edges/SCCM_DeployPackage.md) and
[SCCM_DeployTaskSequence](../../edges/SCCM_DeployTaskSequence.md) definitions
retain proven chosen-code deployment authority to a confirmed empty device
collection when each method's own requirements pass. State no current device
targets in the panel. Require
a successful complete membership read, infer no future member, and recalculate
coverage when membership changes. Failed or incomplete reads do not confirm
emptiness. This does not waive any HijackDeployed scheduled future-run requirement.
The owner also requested preserving the [four collection coverage diagrams](../../proposals/2026-12-08-permission-edge-review.md#four-collection-coverage-diagrams-retained-for-implementation)
as implementation and validation cases:

| Case | Required result |
|---|---|
| Client1 has a future package run; Client2 completed and will not rerun | Individual Client1 hijack only for this route; no whole-Servers shortcut. |
| Alice's complete authority covers Pilot Servers, a smaller real collection | Summarize Pilot Servers; do not broaden to Servers or duplicate the same route with individual action edges. |
| Membership read is incomplete, but Client1's full route is independently verified | Retain that individual route, withhold unsupported collection coverage and report the collection evidence gap. |
| Membership is complete but Client2's future run is unknown | Retain verified Client1 hijack; mark Client2 execution unknown rather than confirmed absent. |

Also check the normal complete-collection case: reuse collection membership,
with one action edge instead of repeated individual action edges for the same
route. Assess changes the actor can make before treating current settings as
blocking conditions. Temporary offline status alone does not establish a failed
execution route. Preserve the difference between confirmed absence and unknown
evidence across independent snapshots. These are planned checks, not reported
integration results; no code or schema changes are authorized by the diagrams.

The owner-authorized [role-modification package study](../../research/2026-12-17-role-modification-deploy-versus-hijack.md)
now supplies a concrete expected outcome: an actor assigned an empty collection
can acquire object modification through its editable role and hijack an existing
package deployed elsewhere, while the target collection blocks a new deployment
and self-assignment expansion. The same native deployment succeeds when that
collection is assigned. Preserve separate Deploy/Hijack route checks when
combining names. Include the recorded unchanged-assignment refresh step and
policy-acceleration limitation in the evidence; do not treat the initial stale
control denials as valid boundary tests. Other workloads and exact names remain
under review; this does not authorize collector or schema edits.

The owner selected SCCM_SecurityScope nodes for readable Composition and visible
remediation points. Keep their supporting scope relationships non-traversable
and preserve each grant's role/scope/collection pairing and independent routes.
Layout B is selected: SCCM_RoleAssignment contains each source grant's role,
collections and security scopes; SCCM_AdminScope represents effective permissions
calculated from applicable SCCM_AdminUser records, including group-backed records.
The [effective-access edge reference](../../edges/SCCM_HasEffectiveAccess.md)
and action-edge documents capture the distinction in their Composition diagrams.
SCCM_HasAssignment links each administrator record to its grants; SCCM_Contains
links each grant to its role, collections and security scopes. Both are
non-traversable. Source assignment identity/grouping and schema remain under
review in the [design](../../proposals/2026-12-08-permission-edge-review.md#selected-role-assignment-nodes).
Share an AdminScope only when the actors' complete calculated results match,
including actions, targets, execution rights, timing and material conditions.
Keep informational claims actor-correct and source proofs separate; do not share
only an overlapping subset of otherwise different complete results. See the
[effective-access sharing case](../../edges/SCCM_HasEffectiveAccess.md#case-actors-share-an-identical-complete-result).
When a complete observation establishes changed permissions, recalculate the
actor's complete result, omit the unsupported entry from this run and reuse a matching result
or create a separate AdminScope. Other actors retain the original result only
while independently qualified. Do not change shared capabilities for one actor
without checking all attached actors. Failed or incomplete reads do not confirm
revocation. See the [changed-permission case](../../edges/SCCM_HasEffectiveAccess.md#case-an-actors-permissions-change-after-sharing).
Verify reproducible result IDs and current-run output. BloodHound reconciliation is outside collector scope.
The owner selected a [distinct summary for unrestricted authority obtainable by role editing](../../proposals/2026-12-08-permission-edge-review.md#selected-summary-for-unrestricted-administration-obtained-through-role-editing).
Require an actually sufficient permitted role-operation edit and unrestricted
operations, with the needed object-scope and collection boundaries already
assigned for each summarized site. The summary does not bundle expansion of
administrator assignments. Verify any separate grant/change and its permitted
boundaries instead of assuming role editing supplies it. Preserve the
required edit; ordinary already-held HasFullControl is a different claim.
Suppress only individual role-edit execution edges supported solely by the
same broad proof, keeping complete method evidence and independently supported
narrow routes. Informational approval-dependent claims retain their own
eligibility. Check broad-only, narrow-only, independent alternatives, incomplete
proof, restricted roles named Full Administrator and new snapshots after changes.
The owner selected [clearer names across these related meanings](../../proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits).
The selected names are SCCM_HasFullControl, SCCM_AssignFullControl and
SCCM_ModifyRoleToFullControl. Source fields, panels, traversal and schema remain
pending; current code still uses SCCM_AllPermissions and
SCCM_AssignAllPermissions until implementation is separately approved.
The [three references and five endpoint combinations](../../proposals/2026-12-08-permission-edge-review.md#naming-review-held-administration-grants-and-role-permission-edits)
cover AdminScope-to-Site paths and the independent Provider Computer and site
MSSQL_Database assignment routes. Preserve their own coverage/confidence and do
not duplicate direct principal-to-Site RBAC paths.

The owner selected [SCCM_AssignRoleAndDeploy](../../edges/SCCM_AssignRoleAndDeploy.md)
for complete deployment obtainable through native Administrative Users Add or
Modify and a permitted existing-role assignment to an identity the actor can use.
Keep Add/new-entry and Modify/existing-record proofs separate, including actual
grant boundaries, recipient control, chosen code, deployment and execution
conditions. This is neither a role-definition edit nor necessarily unrestricted
FullControl. Show current delegation grants in Composition and keep proposed
future assignments as evidence, not already-existing graph relationships.
The saved narrow-grant tests do not prove the exact downstream deployment
sequence; require complete live/evidence checks before implementation. The [additional assignment consequences](../../proposals/2026-12-08-permission-edge-review.md#restricted-administrator-assignment-changes-and-execution)
cover verified hijack, script execution, status-filter execution and the
non-traversable script case with external approval still missing.

The first release evaluates each consequence through one permission-changing
action from verified current authority, either a role edit or an administrator
assignment change. Reconnection and unchanged-assignment refreshes can remain
part of the proof. Routes requiring both changes are deferred to the
[combined-routes work item](../../../.tickets/3-combined-role-assignment-routes.md).

Test an incomplete deployment-history read with a separate, fully verified
DeployApplication route. Retain deployment and report unknown hijack coverage.
Also test failure of a required deployment read and confirmed absence after a
complete read so the graph can distinguish those outcomes. See the [incomplete-read rule](../../proposals/2026-12-08-permission-edge-review.md#unknown-conditions-and-accepted-assumptions).

Composition shows every independently verified execution route on the selected
edge. Group alternative complete grant proofs within each route. Verify that
shared nodes remain attributable and that each independent snapshot shows
which routes survive a grant removal. See the [Payroll and Inventory case](../../proposals/2026-12-08-permission-edge-review.md#evidence-that-stays-paired).

Retain SCCM_HasPrimaryUser, SCCM_HasCurrentUser and SCCM_HasADLastLogonUser as
traversable client-to-user edges. In Composition, distinguish reported current
sign-in, affinity and historical discovery. Verify that a qualifying path to
the device establishes sufficient host control for the credential or session
consequence. Keep the direct SCCM user-targeted execution checks separate.
See the [selected user-association rule](../../proposals/2026-12-08-permission-edge-review.md#windows-identity-and-supporting-relationships).

Each collector run emits a point-in-time assessment using evidence collected
for that run. Verify changing permissions by comparing independent run outputs.
BloodHound import, reconciliation and history are outside this collector plan.

The principal enters through SCCM_HasEffectiveAccess,
not through a required SCCM_AdminUser hop. Retain built-in remediation meaning through the same
complete permission calculation used for custom roles. The new design covers
the graph's permission relationships and its use of device and user collections.
Keep the SCCM records and mappings as evidence; replace the old access-edge origins
rather than retaining duplicate copies. The design explains each decision,
considered alternatives, affected queries/findings/panels, and required evidence.
`SCCM_ModifyRole` remains informational and non-traversable; calculate
usable execution/delegation gained through role changes as calculated access paths,
with the required change and its supporting assignments explained on that route.
The selected design requires one AdminScope-only permission output, with no
Direct/RSoP CLI mode or duplicate principal-to-target permission copies. Use
one complete calculation, validate emitted paths against an independent
expected-capability list and measure total graph size, elapsed time and memory
on fixed inputs. Assignment nodes alone cannot enforce combinations; derive
complete authority for one actor before sharing it. Recent client-derived user activity may
support conditional user execution when other route requirements pass, using
activity within seven days of the collection snapshot. Keep the activity and
observation times visible; this does not establish another sign-in. User-context
execution targeting a user collection or individual user ends at the verified
AD User. Device-collection deployment set to execute as the logged-in user ends
at SCCM_ClientDevice, using SameHostAs where an AD match exists. Keep the assumed
possible local escalation and explain initial user rights. SYSTEM client execution
ends at SCCM_ClientDevice, using SameHostAs where AD correlation exists. Keep
qualifying conditional user paths with --disable-possible-edges. Role-edit
prerequisites use the selected SCCM_ModifyRoleAndDeploy,
SCCM_ModifyRoleAndHijack, SCCM_ModifyRoleAndRunScript and
SCCM_ModifyRoleAndRunStatusFilter consequences from AdminScope. The first two
group workload families with at least one complete verified mechanism; the
latter two preserve script-approval and site-execution distinctions. Retain
SCCM_ModifyRole as non-traversable evidence. Also retain
[SCCM_ModifyRoleAndRunScriptWithApproval](../../edges/SCCM_ModifyRoleAndRunScriptWithApproval.md)
as non-traversable information when a verified edit supplies chosen-code control
and execution rights but another person's approval remains missing. Require all
other actor-controlled steps, preserve the edit prerequisite, and do not create
an execution path through collection membership. The selected
[consequence references](../../proposals/2026-12-08-permission-edge-review.md#selected-role-modification-consequences)
include paths, full Composition, alternatives and evidence limits. No
intermediate post-edit result node is selected. Other execution prerequisites still apply. New calculations,
sharing details, final properties and schema changes still need their review.
Follow the required [edge documentation standard](../../../.agents/standards/edge-documentation.md).

Keep stable native node IDs, hierarchy ownership and actual assignment boundaries.
Specify relationship names, permitted destinations and calculated node IDs in
the fresh graph design rather than treating old schema behavior as a constraint.
Hand-maintained package and extension schema
copies must agree with emitted kinds. Agreed new edge names are recorded in the
linked design; final properties, route checks and schema still require review
before implementation.

## Deferred work

Deferred means outside this completion effort, not completed or abandoned.

| Work | Existing tracking and decision |
|---|---|
| Additional System Management container rights/site takeover | [Container permissions](../../../.tickets/feature-system-management-container-abuse-Ope-liu7.md). Defer new GenericWrite, WriteDACL, WriteOwner, CreateChild, and inheritance paths. |
| Client-serving management/distribution-point relationships and new Tier Zero rules | [Client-serving relationships](../../../.tickets/feature-connect-reported-management-points-to-clients-and-classify-direct-con-96e3.md). Defer expansion; current rule correctness remains in scope. |
| Credential/secret recovery and registration/decrypted policy or PXE media | [Secret work](../../../.tickets/feature-cred-2-machine-account-registration-and-policy-decryption-http-Ope-t7kv.md), [local recovery](../../../.tickets/feature-cred-4-local-cim-repository-scraping-bad-opsec-Ope-padv.md), [policy work](../../../.tickets/feature-cred-6-pxe-media-download-and-policy-decryption-smb-tftp-Ope-gqwo.md), [network access account relationship](../../../.tickets/task-emit-sccm-hasnetworkaccessaccount-from-local-collection-naa-from-ope-e10b.md). No passwords are recovered in this effort. |
| DHCP/PXE discovery | [DHCP](../../../.tickets/feature-dhcp-collection-and-pxe-credential-theft-chain-cred-1-Ope-o6bh.md). Remove its unsupported advertised choice. |
| New remote client-side WMI | [Remote client WMI](../../../.tickets/feature-wmi-collection-Ope-ew5k.md). Existing SMS Provider fallback and local reads remain supported. |
| Management-point relay | [Corrected MP relay ticket](../../../.tickets/feature-relay-to-management-point-Ope-zaja.md). Garrett Foster's management-point identity relayed to site SQL, as described in the mssqlkaren blog technique; separate from the existing AdminService relay relationship. |
| New NTLM reflection relationship | [Reflection](../../../.tickets/task-flesh-out-disableloopbackcheck-and-add-an-ntlm-reflection-relay-e-ope-961c.md). |
| Parent CAS to child primary takeover | [Hierarchy takeover](../../../.tickets/task-add-takeover-from-parent-cas-to-child-primary-as-possible-assumed-con-d857.md). |
| Low-privilege secondary-site identification research | [Secondary-site research](../../../.tickets/task-positively-identify-a-secondary-site-or-site-server-as-a-plain-do-con-0394.md). |
| Emit default collections solely from a known site | [Default collections](../../../.tickets/task-investigate-emitting-sccm-default-collections-as-soon-as-a-site-i-con-d061.md). |
| Reducing directory queries / `--skip-ad-enum` | [Directory-query options](../../../.tickets/feature-add-skip-ad-enum-option-to-suppress-ad-derived-object-creation-Ope-pofz.md). Defer the whole work item. |
| More domains | One domain is sufficient; exercise the full mayyhem.com hierarchy. |

The standalone Findings/Remediations JSON-report ticket `Ope-exvi` was deleted at
the owner's request because the existing `edges/` drafts cover the findings work.
There is no separate `findings.json` deliverable.

## Order of work and acceptance

For permission-edge implementation, keep the existing collection order and
which phases run at the same time, including LDAP, DNS, HTTP, and every other
collection phase. Ask the owner and wait for explicit approval before changing
the order or concurrency, removing a collection step or anything it collects
or does, or significantly changing what a step does or when it runs. Explain
the proposed change and why it is needed before making it. See the
[proposal's collection approval rule](../../proposals/2026-11-20-sccm-permission-edges.md#approval-required-for-collection-changes).

1. Review the shared proposal and resolve the exact graph/permission designs
   before edits that require those decisions. Confirm `bhe-extensions` ownership
   and the lab finding-generation setup. These are remaining decisions, not
   reasons to repeat the already agreed inclusion/deferral interview.
2. Correct target-file validation and protocol evidence, then completion/fallback
   reporting and required-table failures. Make the approved shared changes in
   separately reviewable work. Test each defect with the smallest realistic
   reproduction and the affected existing tests.
3. Complete instance-specific SCCM SQL topology and Windows/WSL installation
   checks using the local common-library copy. Keep publication and the published
   dependency minimum as final release tasks after the work is complete. Do not
   expand into a separate SQL collector feature project.
4. Implement custom permissions and client-push configuration with their reviewed
   graph designs. Preserve collected facts, derive access in preprocessing, and
   keep conversion easy to follow. Review built-in remediation descriptions.
5. Add log choices, remove inert options, and reconcile help, README, extension
   documentation, fixtures, and architecture explanations with actual behavior.
   Update cross-cutting architecture sections and affected source references in
   the same change; avoid unrelated cleanup of large files.
6. Finish SCCM finding definitions in their own repository and run the combined
   acceptance checks below. Deliver an outside-repository commit guide with
   complete commands and exact expectations, executed as written before handoff.

- [ ] **Before publishing: document every emitted edge kind.** Create or update
  `docs/edges/<exact-relationship-kind>.md` for each final edge kind, following
  the [edge documentation standard](../../../.agents/standards/edge-documentation.md).
  Cover existing and new kinds, traversable and informational relationships,
  including native AD/MSSQL kinds this collector emits. Reconcile emitted kinds,
  declarations, schemas and document filenames; verify complete explanations,
  diagrams, alternatives, Composition, remediation and evidence against the
  implementation. Link the README's implemented edge reference to these files.
  Publishing remains incomplete while any emitted kind lacks a complete,
  reviewed document; placeholders do not count. SCCM finding definitions still
  belong in the separate `bhe-extensions` repository.

| Acceptance area | Required checks |
|---|---|
| Installation/platforms | For this work, fresh installs on Windows and WSL Linux using the local common-library copy, with its revision and local changes recorded; supported Python versions within the declared `>=3.13,<3.15` range; import, help, packaging, and documented commands. Exercise each supported authentication path on its supported platform. Native Windows/current-user authentication stays Windows-only. After completion and publication, separately verify published installs without local redirects before the collector release. |
| Automated checks | Affected tests, the four required CI test files, Ruff, mypy, and package/build checks supported by the project. Keep tests under `tests/` and use an external uv environment. Shared and findings repositories use their own required checks. |
| SCCM lab | Administrator and ordinary-user collection across CAS, primary, secondary, active/passive server arrangements, and distributed roles in mayyhem.com. Verify the same expected evidence on Windows and WSL for supported paths, plus named/nondefault SQL instances. Active testing stays within the authorized lab. |
| Fault handling | Invalid target files, rejected credentials, required-read failures, fallback recovery, unknown signing/EPA, genuine SQL errors, missing required prepared tables, and partial collection. Check saved output, explanation, and final status together. |
| Graph correctness | Compare preprocessing/conversion over the same cached raw bucket before/after changes; explain intended graph differences. Test positive, negative, limited-scope, and unknown-evidence cases. Match actual kinds/properties to approved schemas. |
| Findings | Load the agreed extension/schema and definitions into the lab, generate actual SCCM findings, verify expected positives and absent negatives, and record versions/evidence. |
| Usability and handoff | Copyable mayyhem.com README examples, accurate help/options and limitations, plain-English explanation of the code and alternatives, dependencies/effects, and full numbered manual checks. No staging, committing, or pushing by the agent. |

## Review baseline and remaining decisions

Review checks passed: 283 focused existing tests (84 then 199), Ruff on `src tests`,
and mypy on 63 source files. Tests used the sibling common-library source because
the installed 0.1.4 is insufficient. These are development checks, not proof of a
working published install. One pytest cleanup warning concerned access to an old
temporary directory; subsequent checks used an isolated temporary location.
No live collection, WSL run, or BloodHound finding-generation check was performed
as part of this review. The entire test suite was not run.

Decisions still needed, in dependency order:

- Exact custom-role permission routes and graph relationships, then the verified
  client-push evidence and relationship design. Review schema changes explicitly.
- `bhe-extensions` checkout/access and the lab finding-generation destination.

Implementation is underway; full acceptance remains undone. Keep relevant tickets open
or in progress until their actual checks pass; the review alone does not close
the code-quality or feature tickets.
