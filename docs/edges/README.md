# Edge references

For what each endpoint represents and why it has its own kind, see the
[node references](../nodes/README.md).

The selected permission design replaces the seven role-named attack shortcuts
and selects HasFullControl and AssignFullControl as replacements for the current
AllPermissions and AssignAllPermissions names. Current IsAssigned relationships
remain evidence of the shipped layout. The selected layout uses HasAssignment
and Contains for grant evidence. See the
[decision record](../proposals/2026-12-08-permission-edge-review.md).

The MSSQL section covers the kinds this collector emits. The bundled MSSQL schema
also declares kinds used by other producers. Standalone references here describe
the SCCM collector's contribution rather than redefining the owning graph
semantics.

## Selected permission design

- [SCCM_AssignFullControl](SCCM_AssignFullControl.md)
- [SCCM_AssignRoleAndDeploy](SCCM_AssignRoleAndDeploy.md)
- [SCCM_AssignRoleAndHijack](SCCM_AssignRoleAndHijack.md)
- [SCCM_AssignRoleAndRunScript](SCCM_AssignRoleAndRunScript.md)
- [SCCM_AssignRoleAndRunScriptWithApproval](SCCM_AssignRoleAndRunScriptWithApproval.md)
- [SCCM_AssignRoleAndRunStatusFilter](SCCM_AssignRoleAndRunStatusFilter.md)
- [SCCM_DeployApplication](SCCM_DeployApplication.md)
- [SCCM_DeployBaseline](SCCM_DeployBaseline.md)
- [SCCM_DeployPackage](SCCM_DeployPackage.md)
- [SCCM_DeployTaskSequence](SCCM_DeployTaskSequence.md)
- [SCCM_HasAssignment](SCCM_HasAssignment.md)
- [SCCM_HasEffectiveAccess](SCCM_HasEffectiveAccess.md)
- [SCCM_HasFullControl](SCCM_HasFullControl.md)
- [SCCM_HijackDeployedApplication](SCCM_HijackDeployedApplication.md)
- [SCCM_HijackDeployedBaseline](SCCM_HijackDeployedBaseline.md)
- [SCCM_HijackDeployedPackage](SCCM_HijackDeployedPackage.md)
- [SCCM_HijackDeployedTaskSequence](SCCM_HijackDeployedTaskSequence.md)
- [SCCM_ModifyRole](SCCM_ModifyRole.md)
- [SCCM_ModifyRoleAndDeploy](SCCM_ModifyRoleAndDeploy.md)
- [SCCM_ModifyRoleAndHijack](SCCM_ModifyRoleAndHijack.md)
- [SCCM_ModifyRoleAndRunScript](SCCM_ModifyRoleAndRunScript.md)
- [SCCM_ModifyRoleAndRunScriptWithApproval](SCCM_ModifyRoleAndRunScriptWithApproval.md)
- [SCCM_ModifyRoleAndRunStatusFilter](SCCM_ModifyRoleAndRunStatusFilter.md)
- [SCCM_ModifyRoleToFullControl](SCCM_ModifyRoleToFullControl.md)
- [SCCM_RunScript](SCCM_RunScript.md)
- [SCCM_RunScriptWithApproval](SCCM_RunScriptWithApproval.md)
- [SCCM_RunStatusFilter](SCCM_RunStatusFilter.md)
- [SCCM_Targets](SCCM_Targets.md)

## Traversable user associations

- [SCCM_HasPrimaryUser](SCCM_HasPrimaryUser.md)
- [SCCM_HasCurrentUser](SCCM_HasCurrentUser.md)
- [SCCM_HasADLastLogonUser](SCCM_HasADLastLogonUser.md)

## SCCM topology, identity and infrastructure

- [SCCM_AdminsReplicatedTo](SCCM_AdminsReplicatedTo.md)
- [SCCM_IsMappedTo](SCCM_IsMappedTo.md)
- [SCCM_HasClient](SCCM_HasClient.md)
- [SCCM_HasMember](SCCM_HasMember.md)
- [SCCM_SameHostAs](SCCM_SameHostAs.md)
- [SCCM_Contains](SCCM_Contains.md)
- [SCCM_Controls](SCCM_Controls.md)
- [SCCM_HasStoredAccount](SCCM_HasStoredAccount.md)
- [SCCM_LocalAdminRequired](SCCM_LocalAdminRequired.md)
- [SCCM_CoerceAndRelayToAdminService](SCCM_CoerceAndRelayToAdminService.md)
- [SCCM_CoerceAndRelayToSMB](SCCM_CoerceAndRelayToSMB.md)

## Native AD output

- [GenericAll](GenericAll.md)
- [MemberOf](MemberOf.md)
- [HasSession](HasSession.md)

## MSSQL output from the SCCM collector

- [MSSQL_CoerceAndRelayToMSSQL](MSSQL_CoerceAndRelayToMSSQL.md)
- [MSSQL_Contains](MSSQL_Contains.md)
- [MSSQL_ControlDB](MSSQL_ControlDB.md)
- [MSSQL_ControlServer](MSSQL_ControlServer.md)
- [MSSQL_ExecuteOnHost](MSSQL_ExecuteOnHost.md)
- [MSSQL_GetAdminTGS](MSSQL_GetAdminTGS.md)
- [MSSQL_GetTGS](MSSQL_GetTGS.md)
- [MSSQL_HasLogin](MSSQL_HasLogin.md)
- [MSSQL_HostFor](MSSQL_HostFor.md)
- [MSSQL_IsMappedTo](MSSQL_IsMappedTo.md)
- [MSSQL_MemberOf](MSSQL_MemberOf.md)
- [MSSQL_ServiceAccountFor](MSSQL_ServiceAccountFor.md)

