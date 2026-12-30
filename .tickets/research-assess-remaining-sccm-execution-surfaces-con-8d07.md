---
id: con-8d07
status: open
deps: []
links: [Ope-rhzx, ope-a214, Ope-0t3h]
created: 2026-12-16T20:28:06Z
type: task
priority: 3
tags: [sccm, research, execution, coverage]
updated: 2026-12-16T21:01:13Z
---

# Assess remaining SCCM execution surfaces

Track the unassessed surfaces identified during the
[permission-edge review](../docs/proposals/2026-12-08-permission-edge-review.md#coverage-of-deployment-and-other-execution-methods).
The owner requested this follow-up while continuing the current design of Run
Scripts and site-status-filter execution. This task records research to do; it
does not approve collector features, schema changes or new live experiments.

## To do

- [ ] Assess console-extension import, approval and required installation.
  Establish the actor's actual permissions, security scopes, signing policy,
  approval controls, console host/user, launch conditions and local administrator
  requirement. A possible future console launch is not automatically a scheduled
  operation under HijackDeployed's selected meaning.
- [ ] Assess third-party software-update publishing and deployment. Establish
  chosen-content control, signing and certificate trust, publisher approval,
  publishing/deployment rights, client settings, applicability and a usable
  execution event. Keep this distinct from classic package/program deployment.
- [ ] Assess Remote Control separately from deployment-based execution. Check
  client enablement, network access, permitted viewers, SCCM permissions, full
  control versus view-only, consent, session conditions and achievable authority.
- [ ] Assess additional executable components inside the selected families,
  including application uninstall/repair commands, baseline remediation scripts
  and task-sequence script or alternate-identity steps. Do not generalize the
  saved install/detection, discovery and command-step results to every component.
- [ ] Assess indirect content and targeting routes: writable referenced scripts
  or source files, controllable command inputs, and collection membership changes.
  Establish how the changed data reaches executable code, whether distribution
  or integrity checks permit it, and what actually runs on each target.
- [ ] Reconcile client-push and infrastructure-control coverage with the existing
  [client-push task](feature-client-push-installation-issues-cred-1-elevate-1-Ope-0t3h.md) and existing provider/database/identity paths.
  Avoid duplicate implementation tasks. Client installation, authentication
  coercion, relay, credential access and arbitrary chosen-code execution are
  different claims and need their own evidence.

Run Scripts and status-filter definitions remain part of the active permission
design under [individual permissions](feature-individual-permissions-port-from-powershell-Ope-rhzx.md) and
[edge evidence](task-sccm-edge-composition-property-admin-user-assignallpermissions-ga-ope-a214.md); they are not deferred by this task. Their outstanding
approval, scheduling and event checks stay with those definitions.

## Completion evidence

- Record each surface as supported, unassessed or excluded, with a plain-English
  reason. An unsuccessful or unperformed experiment is not proof that a route
  cannot work.
- Identify exact SCCM versions, permission operations, paired scopes/collections,
  chosen-code control, trust/approval requirements, execution identities, targets
  and events. Link authoritative documentation and any saved lab evidence.
- For supported routes, provide sufficient permission combinations, positive and
  negative cases, failure behavior, collection requirements, and cause-specific
  remediation. Explain whether an existing edge family fits or a new kind is
  proposed; no new kind is approved by this checklist.
- Obtain agreement on retained functionality and the concrete graph design
  before collector or schema edits. Schedule any live experiments within the
  authorized lab and current session's testing constraints.

## Starting references

- [Microsoft console extensions](https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/admin-console-extensions).
- [Microsoft third-party software updates](https://learn.microsoft.com/en-us/intune/configmgr/sum/deploy-use/third-party-software-updates).
- [Microsoft Remote Control security](https://learn.microsoft.com/en-us/intune/configmgr/core/clients/manage/remote-control/security-and-privacy-for-remote-control).
- [Saved execution-permission study](../docs/research/sccm-execution-permissions.md).
- [Saved execution-trigger study](../docs/research/sccm-execution-triggers.md).
