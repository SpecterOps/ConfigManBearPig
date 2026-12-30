<#
.SYNOPSIS
Compare role-editing hijack and deployment rights inside and outside assigned collections.
.DESCRIPTION
Uses only the documented mayyhem.com lab. A harmless recurring package or task
sequence writes an identity marker on PS1-DEV. Fresh accounts start with Security
Roles Read/Modify, replace their own custom role with the collected full operation
list, and try the same deployment and code-edit operations. A dedicated object
scope excludes unrelated site objects. Existing helpers journal temporary objects.
The observer accelerates machine policy retrieval, but never directly runs the
changed program. This is not a passive policy-delivery experiment.
.PARAMETER Credential
Lab administrator for setup, observation and cleanup. Tested operations explicitly
use each fresh restricted account. Passwords are never written to the evidence.
.PARAMETER OutputDirectory
Dedicated evidence and recovery-journal directory. Do not reuse unfinished runs.
.PARAMETER Workload
Package or TaskSequence; each contains only a harmless identity-marker command.
.PARAMETER ObservationSeconds
Maximum observation window per account after changing the existing deployment.
.EXAMPLE
.\tests\integration\permissions\role_modification_routes.ps1 -Credential (Get-Credential MAYYHEM\domainadmin) -OutputDirectory "$env:TEMP\cmbp-role-routes" -Workload Package
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][pscredential] $Credential,
    [Parameter(Mandatory=$true)][string] $OutputDirectory,
    [ValidateSet('Package','TaskSequence')][string] $Workload='Package',
    [ValidateRange(60,900)][int] $ObservationSeconds=300
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.psm1') -Force
. (Join-Path $PSScriptRoot 'execution_helpers.ps1')
$context=New-LabContext $Credential $OutputDirectory
$results=[Collections.Generic.List[object]]::new()
$markers=[Collections.Generic.List[object]]::new()
$actors=[Collections.Generic.List[object]]::new()
$report=[ordered]@{ runTag=$context.RunTag; workload=$Workload; startedUTC=[DateTime]::UtcNow.ToString('o'); cases=@(); cleanupComplete=$false }

function Save-RouteResults {
    $report.cases=@($results.ToArray())
    $report | ConvertTo-Json -Depth 18 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'results.json') -Encoding UTF8
}

function Get-OriginalRoleSnapshot {
    @(Get-LabObjects $context.Scope 'SELECT * FROM SMS_Role' | Where-Object { $_.RoleName -notlike ($context.RunTag+'*') } | Sort-Object RoleID | ForEach-Object {
        # Operations is a lazy provider property. Enumeration alone omits it;
        # retrieve each instance before comparing permission definitions.
        $_.Get()
        [ordered]@{ id=$_.RoleID; name=$_.RoleName; operations=@($_.Operations | Sort-Object ObjectTypeID | ForEach-Object { [ordered]@{ type=$_.ObjectTypeID; mask=$_.GrantedOperations } }) }
    }) | ConvertTo-Json -Depth 8 -Compress
}

try {
    $report.originalRolesBefore=Get-OriginalRoleSnapshot
    $target=New-LabCollection $context 'role-route one-device target'
    Add-LabCollectionDevice $context $target 16777230
    $empty=New-LabCollection $context 'role-route empty editor boundary'
    $scopeName=$context.RunTag+' isolated package objects'
    $category=Invoke-LabConsole $Credential $Credential {
        param($name)
        $scope=New-CMSecurityScope -Name $name -Description 'Temporary role-route permission experiment'
        [pscustomobject]@{ ID=$scope.CategoryID; Name=$scope.CategoryName }
    } @($scopeName)
    if (-not $category.ID) { throw 'New security scope returned no ID.' }
    Add-LabResource $context 'WMI' ('SMS_SecuredCategory.CategoryID="'+$category.ID+'"') 'CategoryName' $scopeName
    $initialMarker=New-ExecutionMarker $Workload
    $markers.Add($initialMarker)
    $item=New-ExecutionWorkload $context $Workload $target $initialMarker $true
    $report.initialExecution=Wait-InitialExecution $context 'PS1-DEV' $item $initialMarker
    $null=Invoke-LabConsole $Credential $Credential {
        param($id,$workload,$scopeName)
        if ($workload -eq 'Package') { $object=Get-CMPackage -Id $id -Fast }
        else { $object=Get-CMTaskSequence -TaskSequencePackageId $id -Fast }
        Add-CMObjectSecurityScope -InputObject $object -Name $scopeName
        Remove-CMObjectSecurityScope -InputObject $object -Name 'Default' -Force
    } @($item.ID,$Workload,$scopeName)
    $report.targetCollection=$target.CollectionID
    $report.emptyCollection=$empty.CollectionID
    $report.objectScope=$category.ID
    $report.item=$item
    $persistentCount=$context.Resources.Count
    foreach ($boundary in @('outside','inside')) {
        Write-Host "Testing role modification with target $boundary the assigned collection"
        $case=[ordered]@{ boundary=$boundary; beforeEditAccepted=$false; roleEditAccepted=$false; deploymentAccepted=$false; codeEditAccepted=$false; verifiedSystemExecution=$false; observerPolicyRefreshes=0 }
        $results.Add($case)
        try {
            $actor=New-LabUser $context
            $actors.Add($actor)
            $role=New-LabRole $context @(@{ObjectTypeID=27;GrantedOperations=3}) 'role-editor initial rights only'
            $assigned=$empty.CollectionID
            if ($boundary -eq 'inside') { $assigned=$target.CollectionID }
            else { Write-Host 'Outside case retains an empty assigned collection.' }
            $admin=New-LabAdmin $context $actor @(@{Role=$role.RoleID;Collections=@($assigned);Scopes=@($category.ID)})
            $case.actor=$actor.Name; $case.role=$role.RoleID; $case.assignedCollection=$assigned
            $case.initialOperations=@(@{ObjectTypeID=27;GrantedOperations=3})
            $marker=New-ExecutionMarker $Workload
            $markers.Add($marker)
            $case.markerPath=$marker.Path; $case.markerNonce=$marker.Nonce
            try {
                Set-ExecutionCode $context $actor $item $marker 'Command'
                $case.beforeEditAccepted=$true
                Write-Warning 'Initial role unexpectedly permitted command modification.'
            }
            catch { $case.beforeEditError=Get-LabError $_; Write-Host ('Initial command edit rejected: '+$case.beforeEditError.message) }
            $actorScope=New-LabScope $actor.Credential
            $editable=Get-LabObject $actorScope $role.Path.RelativePath
            $editable.Operations=ConvertTo-LabOperations $actorScope $context.FullOperations
            $null=$editable.Put()
            $case.roleEditAccepted=$true
            $saved=Get-LabObject $context.Scope $role.Path.RelativePath
            $case.savedOperations=@($saved.Operations | ForEach-Object { @{ ObjectTypeID=$_.ObjectTypeID; GrantedOperations=$_.GrantedOperations } })
            $actorScope=New-LabScope $actor.Credential
            # Resave exactly the existing assignment using the actor's newly
            # acquired Administrative Users Modify permission. This requests no
            # wider collection or scope and records any provider refresh step.
            try {
                $unchangedAdmin=Get-LabObject $actorScope $admin.Path.RelativePath
                $unchangedAdmin.Permissions=ConvertTo-LabAssignments $actorScope @(@{Role=$role.RoleID;Collections=@($assigned);Scopes=@($category.ID)})
                $null=$unchangedAdmin.Put()
                $case.unchangedAssignmentSaveAccepted=$true
                Write-Host 'Existing assignment resaved without widening its boundaries.'
            }
            catch { $case.unchangedAssignmentSaveAccepted=$false; $case.refreshError=Get-LabError $_; Write-Warning ('Unchanged assignment save failed: '+$case.refreshError.message) }
            $actorScope=New-LabScope $actor.Credential
            $storedAdmin=Get-LabObject $context.Scope $admin.Path.RelativePath
            $case.savedAssignments=@($storedAdmin.Permissions | ForEach-Object { @{ role=$_.RoleID; category=$_.CategoryID; type=$_.CategoryTypeID } })
            # A fresh provider connection observes the revised rights. Copy the
            # working advertisement's schedule/flags; the inside case controls
            # for a malformed request, while the outside case tests its boundary.
            $template=Get-LabObject $context.Scope ('SMS_Advertisement.AdvertisementID="'+$item.AssignmentID+'"')
            $advert=New-LabInstance $actorScope 'SMS_Advertisement'
            $advert.AdvertisementName=$context.RunTag+' '+$boundary+' actor deployment'
            $advert.PackageID=$item.ID
            $advert.ProgramName=$template.ProgramName
            $advert.CollectionID=$target.CollectionID
            foreach ($property in @('AdvertFlags','RemoteClientFlags','PresentTime','AssignedSchedule','OfferType','TimeFlags')) {
                $advert[$property]=$template[$property]
            }
            try {
                $createdPath=$advert.Put()
                Add-LabResource $context 'WMI' $createdPath.RelativePath 'AdvertisementName' $advert.AdvertisementName
                $case.deploymentAccepted=$true
                $case.newDeploymentPath=$createdPath.RelativePath
                Write-Host 'Fresh deployment accepted.'
            }
            catch { $case.deploymentError=Get-LabError $_; Write-Host ('Fresh deployment rejected: '+$case.deploymentError.message) }
            # Also test whether the expanded role can simply widen its own
            # assignment. Acceptance would invalidate a claimed boundary.
            try {
                $changedAdmin=Get-LabObject $actorScope $admin.Path.RelativePath
                $changedAdmin.Permissions=ConvertTo-LabAssignments $actorScope @(@{Role=$role.RoleID;Collections=@($target.CollectionID);Scopes=@($category.ID)})
                $null=$changedAdmin.Put()
                $case.assignmentWidenAccepted=$true
                Write-Host 'Assignment replacement accepted.'
            }
            catch { $case.assignmentWidenAccepted=$false; $case.assignmentError=Get-LabError $_; Write-Host ('Assignment replacement rejected: '+$case.assignmentError.message) }
            Set-ExecutionCode $context $actor $item $marker 'Command'
            $case.codeEditAccepted=$true
            $case.codeEditedUTC=[DateTime]::UtcNow.ToString('o')
            $case.deploymentBeforeModification=@{ id=$template.AdvertisementID; collection=$template.CollectionID; flags=$template.AdvertFlags; schedules=@($template.AssignedSchedule | ForEach-Object {$_.GetText([System.Management.TextFormat]::Mof)}) }
            # Only policy retrieval/evaluation is accelerated. No ExecuteProgram,
            # RunScript, rerun notification or schedule edit is used to run code.
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $lastRefresh=-30
            while ($watch.Elapsed.TotalSeconds -lt $ObservationSeconds) {
                $observed=Read-ExecutionMarker $Credential 'PS1-DEV' $marker
                if ($observed.nonce -eq $marker.Nonce -and $observed.sid -eq 'S-1-5-18') {
                    $case.verifiedSystemExecution=$true
                    $case.observedMarker=$observed
                    $case.observedUTC=[DateTime]::UtcNow.ToString('o')
                    Write-Host 'Changed command executed as SYSTEM.'
                    break
                }
                # An absent marker is expected while revised policy is in transit.
                if ($watch.Elapsed.TotalSeconds-$lastRefresh -ge 30) {
                    $null=Invoke-LabDevice -Credential $Credential -ComputerName 'PS1-DEV' -ScriptBlock {
                        foreach ($schedule in @('{00000000-0000-0000-0000-000000000021}','{00000000-0000-0000-0000-000000000022}')) {
                            $null=Invoke-WmiMethod -Namespace root\ccm -Class SMS_Client -Name TriggerSchedule -ArgumentList $schedule
                        }
                    }
                    $case.observerPolicyRefreshes++
                    $lastRefresh=$watch.Elapsed.TotalSeconds
                    Write-Host ('Waiting for scheduled execution; elapsed '+[int]$watch.Elapsed.TotalSeconds+' seconds.')
                }
                # Between refresh intervals there is no new operational decision.
                Save-RouteResults
                Start-Sleep -Seconds 5
            }
            if (-not $case.verifiedSystemExecution) { Write-Warning 'No matching SYSTEM marker within the observation window.' }
            else { Write-Host ('Verified '+$boundary+' scheduled execution route.') }
        }
        catch { $case.error=Get-LabError $_; Write-Warning ($case.error | ConvertTo-Json -Compress) }
        finally {
            Remove-LabResources $context -KeepFirst $persistentCount
            $case.cleanupComplete=$context.Resources.Count -eq $persistentCount
            Save-RouteResults
        }
    }
}
catch { $report.error=Get-LabError $_; Write-Warning ($report.error | ConvertTo-Json -Compress); throw }
finally {
    try { Remove-LabResources $context }
    finally {
        foreach ($marker in $markers) { Remove-LabMarker $Credential $marker }
        foreach ($actor in $actors) {
            $sam=$actor.Name.Split('\')[-1]
            foreach ($discovered in @(Get-LabObjects $context.Scope ("SELECT * FROM SMS_R_User WHERE UserName='"+$sam+"' AND WindowsNTDomain='MAYYHEM'"))) {
                Write-Host ('Removing this run temporary discovered user '+$sam)
                $discovered.Delete()
            }
            # No matching discovery record is expected when discovery has not run.
        }
        $report.originalRolesAfter=Get-OriginalRoleSnapshot
        $report.originalRolesUnchanged=$report.originalRolesBefore -eq $report.originalRolesAfter
        $report.cleanupComplete=$context.Resources.Count -eq 0
        $report.completedUTC=[DateTime]::UtcNow.ToString('o')
        Save-RouteResults
    }
}
