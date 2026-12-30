---
id: 1
status: open
deps: []
links: [ope-6b93, con-5e71]
created: 2026-12-16T22:31:07Z
updated: 2026-12-16T22:32:13Z
type: feature
priority: 2
tags: [sccm, clientdevice, remoteregistry, lowpriv]
---

# Detect SCCM clients from the Configuration Manager Agent registry key

## Problem

An ordinary domain user can identify installed SCCM clients through a remotely
readable event-source registration, even without SCCM administrator rights.
Use that evidence to add an SCCM_ClientDevice when other collection methods
have not already identified the device.

## Desired outcome

During the RemoteRegistry collection phase, check for this exact subkey:

```text
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\Configuration Manager Agent
```

When the subkey is present, collect evidence for the target host and emit an
SCCM_ClientDevice through the existing preprocess and convert stages. Presence
is the requested detection condition; do not require a particular message-file
path or additional registry values. Reuse the existing device identity and
matching rules so a device found through several methods is not duplicated.

This detection must also work with the option to scan all domain computers.
When that option and RemoteRegistry collection are enabled, check the subkey
on every eligible computer supplied by that scan, including computers not
previously identified as SCCM-related. Do not require an SCCM-related name,
CmRcService SPN, site-system role, known site code, or an existing client node
before attempting the check. Continue to honor the scan's target restrictions.

## Lab findings

- During the November 2026 investigation, all 13 installed lab clients had this
  subkey and ran client version 5.00.9128.1007.
- Remote reads as MAYYHEM\lowpriv succeeded on 12 of 13 clients. Their key
  permissions granted Authenticated Users read access.
- PS1-DEV also had the key and the same read permission, confirmed locally,
  but its remote read failed because Remote Registry was disabled and stopped.
- Successful reads returned TypesSupported=7 and an EventMessageFile pointing
  to climsgs.dll. PS1-MP used C:\SMS_CCM\climsgs.dll; the other remotely readable
  clients used C:\Windows\CCM\climsgs.dll.
- The similarly named SMS Client event-source key was present on only eight
  clients. It belongs to server message registration and must not substitute
  for the Configuration Manager Agent check.

## Acceptance criteria

1. A successful read of the subkey results in an SCCM_ClientDevice, including
   when SCCM administrator collection did not identify that device.
2. Detection works with either observed message-file location and depends on
   subkey presence, rather than those sample values.
3. Existing evidence for the same device is combined without duplicate nodes
   or loss of information collected by another method.
4. A missing key does not create a device. Access denial, timeout, and an
   unavailable Remote Registry connection are reported distinctly from a
   missing key; none is treated as proof that the client is absent.
5. Add focused offline tests for presence, absence, connection/read failures,
   and combining evidence from multiple collection methods. Repeat a live
   lowpriv read and graph-output check on the authorized lab clients, recording
   any unreachable devices separately.
6. Update README.md and the relevant ARCHITECTURE.md sections when implementing
   the behavior. No schema changes are approved by this work item.
7. Verify the all-domain-computers option with RemoteRegistry enabled: an
   otherwise unrecognized computer with the subkey produces an SCCM_ClientDevice;
   a computer without the subkey does not. Include an offline check that such
   targets reach this registry check, plus a live lowpriv scan in the authorized
   lab. Do not let prior SCCM discovery filter these computers out.

## Implementation questions

Review how the existing device model represents registry-only evidence when
the client GUID, resource ID, or assigned site is unknown. Do not invent these
values. Key presence identifies an installation registration; it does not by
itself prove that the client service is currently running or healthy.

The current Python CLI and README did not expose an identifiable
all-domain-computers option during this work-item update. Confirm its actual
name and implementation location before implementation; compatibility with
that scan is an explicit requirement, not a claim that the option already
exists in this checkout.

This item records the requested enhancement. Implementation has not started.
