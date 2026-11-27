#Requires -Version 7.2
<#
.SYNOPSIS
    Sets up the msx pilot in a Microsoft 365 tenant in one run.

.DESCRIPTION
    Configures, adding only what's missing:
      - the msx app registration: redirect URI, no implicit grant, the four MSX.* app roles,
        the delegated Graph and Defender for Endpoint permissions, and admin consent for them;
      - the pilot account msx acts as (Global Reader, Directory Readers, Intune Administrator,
        and the MSX.Admin app role), the test user (the blocked user) and an optional healthy test user;
      - a security group of the test users, for the Intune MDM user scope;
      - licences for those accounts (-LicenseSku);
      - a Conditional Access policy requiring a compliant device, for the test user only.

    Run it after Defender for Endpoint is set up in the tenant. Defender's API (WindowsDefenderATP)
    only exists in a tenant once Defender does, and the script stops before changing anything
    without it. -SkipDefender configures everything else; run it again after Defender.

    Safe to run again: it reads first and changes only what's missing. It never deletes or
    narrows anything, except that it turns implicit grant off on the msx app (msx must not have
    it). It never changes a tenant-wide setting and never handles the app's client secret, which
    lives in the deployment's secrets. Everything it creates is named "MSX pilot ...".
    Run it with -DryRun first: it reads the tenant and prints what it would change.

    It can't do what has no documented Graph API, and lists those at the end: starting the
    licence trials, Defender's own setup and its Intune connection, onboarding and enrolling the
    VMs, the pilot account's Defender roles, and the Intune MDM user scope (Learn documents no
    methods for mobilityManagementPolicy).

    Every call was checked against its Microsoft Learn page on 2026-10-13 (graph/api/...):
    application-get, application-update, serviceprincipal-post-serviceprincipals,
    oauth2permissiongrant-list, oauth2permissiongrant-post, oauth2permissiongrant-update,
    user-post-users, rbacapplication-list-roleassignments, rbacapplication-post-roleassignments,
    serviceprincipal-list-approleassignedto, serviceprincipal-post-approleassignedto,
    group-post-groups, group-post-members, subscribedsku-list, user-assignlicense,
    identitysecuritydefaultsenforcementpolicy-get, conditionalaccessroot-list-policies,
    conditionalaccessroot-post-policies. Role template IDs: entra/identity/
    role-based-access-control/permissions-reference.

    Needs PowerShell 7.2+ and the Graph SDK's authentication module:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser

.PARAMETER ClientId
    The msx app registration's Application (client) ID: the MSX_ENTRA_CLIENT_ID secret's value.

.PARAMETER PortalUrl
    The msx portal's public https URL, e.g. https://msx.contoso.com. Its Microsoft sign-in
    callback (<PortalUrl>/auth/m365/callback) is added to the app's redirect URIs.

.PARAMETER PilotUpn
    The account msx acts as in the tenant: a dedicated account, not a Global Administrator.
    Created if missing; you're prompted for its first password.

.PARAMETER TestUserUpn
    The test user the Conditional Access policy targets (the blocked user). Created if missing.

.PARAMETER HealthyUserUpn
    Optional: the user of the healthy test VM. Created if missing.

.PARAMETER LicenseSku
    skuPartNumber values to assign to the pilot and test accounts. Leave it out to see which
    SKUs the tenant has with free units.

.PARAMETER ConditionalAccessState
    The new policy's state: enabled (default), enabledForReportingButNotEnforced or disabled.

.EXAMPLE
    ./Set-MsxPilotTenant.ps1 -ClientId 00000000-0000-0000-0000-000000000000 `
        -PortalUrl https://msx.contoso.com -PilotUpn msx-pilot@contoso.com -TestUserUpn user1@contoso.com -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$ClientId,
    [Parameter(Mandatory)][ValidatePattern('^https://')][string]$PortalUrl,
    [Parameter(Mandatory)][string]$PilotUpn,
    [Parameter(Mandatory)][string]$TestUserUpn,
    [string]$HealthyUserUpn,
    [string[]]$LicenseSku = @(),
    [string]$UsageLocation = 'US',
    [ValidateSet('enabled', 'enabledForReportingButNotEnforced', 'disabled')]
    [string]$ConditionalAccessState = 'enabled',
    [string]$TenantId,
    [switch]$SkipDefender,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# --- What msx needs (docs/hosting.md, "App registration") -------------------------

$Graph = 'https://graph.microsoft.com/v1.0'
$RedirectUri = "$($PortalUrl.TrimEnd('/'))/auth/m365/callback"
$GraphAppId = '00000003-0000-0000-c000-000000000000'
$GraphScopes = @(
    'openid', 'profile', 'offline_access',
    'AuditLog.Read.All', 'Policy.Read.ConditionalAccess', 'IdentityRiskyUser.Read.All',
    'Directory.Read.All', 'User-LifeCycleInfo.Read.All', 'Device.Read.All',
    'Group.ReadWrite.All', 'GroupMember.ReadWrite.All',
    'DeviceManagementManagedDevices.Read.All', 'DeviceManagementManagedDevices.PrivilegedOperations.All',
    'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All',
    'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All'
)
$DefenderApiName = 'WindowsDefenderATP'
$DefenderScopes = @('Machine.Read', 'SecurityRecommendation.Read', 'Software.Read', 'Vulnerability.Read')
$MsxAppRoles = @(
    @{ value = 'MSX.Viewer'; displayName = 'MSX viewer'; description = 'Reads only.' }
    @{ value = 'MSX.Operator'; displayName = 'MSX operator'; description = 'Diagnoses, plans and schedules.' }
    @{ value = 'MSX.Approver'; displayName = 'MSX approver'; description = 'Approves (including standing grants), executes, verifies and rejects.' }
    @{ value = 'MSX.Admin'; displayName = 'MSX admin'; description = 'An approver who also changes notification settings.' }
)
$PilotAppRole = 'MSX.Admin'
# Built-in role template IDs, from Learn's Entra permissions reference.
$PilotDirectoryRoles = [ordered]@{
    'Global Reader'        = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
    'Directory Readers'    = '88d8e3e3-8f55-4a1e-953a-9b9898b8876b'
    'Intune Administrator' = '3a2c62db-5318-420d-8d74-23affee5d9d5'
}
$TestGroupName = 'MSX pilot test users'
$TestGroupNickname = 'msx-pilot-test-users'
$CaPolicyName = 'MSX pilot: require a compliant device (test user)'

# What this script itself asks for when it signs in.
$ConnectScopes = @(
    'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All',
    'Directory.Read.All', 'RoleManagement.ReadWrite.Directory', 'User.ReadWrite.All',
    'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'LicenseAssignment.ReadWrite.All',
    'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess'
)

# --- Helpers -----------------------------------------------------------------------------------

$script:Results = [System.Collections.Generic.List[object]]::new()
# A step that waits on an earlier one: "would do" in a dry run, "skipped" when that step failed.
$Pending = if ($DryRun) { 'would do' } else { 'skipped' }

function Write-Result([string]$Step, [string]$Outcome, [string]$Detail = '') {
    $script:Results.Add([pscustomobject]@{ Step = $Step; Outcome = $Outcome; Detail = $Detail })
    $color = @{ ok = 'DarkGray'; done = 'Green'; 'would do' = 'Cyan'; skipped = 'Yellow'; manual = 'Yellow'; failed = 'Red' }[$Outcome]
    $line = '{0,-9} {1}' -f $Outcome, $Step
    if ($Detail) { $line += " - $Detail" }
    Write-Host $line -ForegroundColor $color
}

function Invoke-Graph([string]$Method, [string]$Path, $Body) {
    $request = @{ Method = $Method; Uri = "$Graph/$Path"; OutputType = 'PSObject' }
    if ($null -ne $Body) {
        $request.Body = $Body | ConvertTo-Json -Depth 20 -Compress
        $request.ContentType = 'application/json'
    }
    Invoke-MgGraphRequest @request
}

function Get-GraphAll([string]$Path) {
    $items = [System.Collections.Generic.List[object]]::new()
    $next = "$Graph/$Path"
    while ($next) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        foreach ($item in @($page.value)) { if ($null -ne $item) { $items.Add($item) } }
        $next = $page.'@odata.nextLink'
    }
    $items.ToArray()
}

function Format-Filter([string]$Expression) { '$filter=' + [uri]::EscapeDataString($Expression) }

function Format-Literal([string]$Value) { "'" + ($Value -replace "'", "''") + "'" }

# Runs one change, or reports it under -DryRun. Returns the change's result, or $null.
function Invoke-Change([string]$Step, [string]$Detail, [scriptblock]$Action) {
    if ($DryRun) { Write-Result $Step 'would do' $Detail; return $null }
    try {
        $result = & $Action
        Write-Result $Step 'done' $Detail
        return $result
    } catch {
        Write-Result $Step 'failed' "${Detail}: $($_.Exception.Message)"
        return $null
    }
}

function Resolve-Scopes($ServicePrincipal, [string[]]$Names, [string]$Api) {
    $byName = @{}
    foreach ($scope in @($ServicePrincipal.oauth2PermissionScopes)) { $byName[$scope.value] = $scope.id }
    $unknown = @($Names | Where-Object { -not $byName.ContainsKey($_) })
    if ($unknown.Count) { throw "$Api doesn't offer these delegated permissions: $($unknown -join ', ')" }
    $Names | ForEach-Object { [pscustomobject]@{ Name = $_; Id = $byName[$_] } }
}

function Get-UserByUpn([string]$Upn) {
    $filter = Format-Filter "userPrincipalName eq $(Format-Literal $Upn)"
    @(Get-GraphAll "users?$filter&`$select=id,userPrincipalName,usageLocation,assignedLicenses") | Select-Object -First 1
}

function Get-OrCreateUser([string]$Upn, [string]$DisplayName, [bool]$NeedsUsageLocation) {
    $user = Get-UserByUpn $Upn
    if ($user) {
        Write-Result "Account $Upn" 'ok' 'exists'
        if ($NeedsUsageLocation -and -not $user.usageLocation) {
            Invoke-Change "Usage location for $Upn" "set to $UsageLocation, needed for licences" {
                Invoke-Graph PATCH "users/$($user.id)" @{ usageLocation = $UsageLocation }
            } | Out-Null
        }
        return $user
    }
    if ($DryRun) { Write-Result "Account $Upn" 'would do' "create '$DisplayName'"; return $null }
    $password = Read-Host -AsSecureString "First password for $Upn (changed at first sign-in)"
    $body = @{
        accountEnabled    = $true
        displayName       = $DisplayName
        mailNickname      = ($Upn.Split('@')[0] -replace '[^A-Za-z0-9._-]', '')
        userPrincipalName = $Upn
        usageLocation     = $UsageLocation
        passwordProfile   = @{ forceChangePasswordNextSignIn = $true; password = (ConvertFrom-SecureString $password -AsPlainText) }
    }
    Invoke-Change "Account $Upn" "create '$DisplayName'" { Invoke-Graph POST 'users' $body }
}

# --- Sign in and read everything before changing anything --------------------------------------

if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
    throw 'Install the Graph SDK authentication module first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication
$connect = @{ Scopes = $ConnectScopes; NoWelcome = $true }
if ($TenantId) { $connect.TenantId = $TenantId }
Connect-MgGraph @connect
$me = Invoke-Graph GET 'me?$select=id,userPrincipalName'
$mode = if ($DryRun) { ' (dry run: nothing will change)' } else { '' }
Write-Host "Tenant $((Get-MgContext).TenantId), signed in as $($me.userPrincipalName)$mode"
if ($PilotUpn -eq $me.userPrincipalName) {
    throw 'Use a dedicated pilot account, not the account running this script: msx acts with whatever that account holds.'
}

$apps = @(Get-GraphAll ("applications?$(Format-Filter "appId eq '$ClientId'")" +
    '&$select=id,appId,displayName,signInAudience,web,appRoles,requiredResourceAccess'))
if ($apps.Count -ne 1) { throw "There's no app registration with client ID $ClientId in this tenant." }
$app = $apps[0]

$graphSp = @(Get-GraphAll ("servicePrincipals?$(Format-Filter "appId eq '$GraphAppId'")" +
        '&$select=id,appId,oauth2PermissionScopes')) | Select-Object -First 1
$graphScopeIds = @(Resolve-Scopes $graphSp $GraphScopes 'Microsoft Graph')

$defenderSps = @(Get-GraphAll ("servicePrincipals?$(Format-Filter "displayName eq '$DefenderApiName'")" +
        '&$select=id,appId,displayName,oauth2PermissionScopes'))
$defenderSp = $null
if ($defenderSps.Count -gt 1) {
    throw "This tenant has $($defenderSps.Count) service principals named $DefenderApiName; expected one."
} elseif ($defenderSps.Count -eq 1) {
    $defenderSp = $defenderSps[0]
    $defenderScopeIds = @(Resolve-Scopes $defenderSp $DefenderScopes 'Defender for Endpoint')
} elseif (-not $SkipDefender) {
    throw ("Defender for Endpoint isn't set up in this tenant yet: its $DefenderApiName API isn't here, " +
        'so its permissions can''t be added. Set Defender up first and run this again, or pass ' +
        '-SkipDefender to configure everything else now. Nothing was changed.')
}

# --- The msx app registration ------------------------------------------------------------------

if ($app.signInAudience -ne 'AzureADMyOrg') {
    Write-Result 'Single-tenant app' 'failed' "it's $($app.signInAudience); msx expects AzureADMyOrg. Not changed."
} else {
    Write-Result 'Single-tenant app' 'ok'
}

$web = $app.web
$redirects = @($web.redirectUris)
$implicitOn = [bool]($web.implicitGrantSettings.enableAccessTokenIssuance -or $web.implicitGrantSettings.enableIdTokenIssuance)
if ($redirects -contains $RedirectUri -and -not $implicitOn) {
    Write-Result 'Redirect URI, no implicit grant' 'ok'
} else {
    $changes = @()
    if ($redirects -notcontains $RedirectUri) { $changes += "add $RedirectUri" }
    if ($implicitOn) { $changes += 'turn implicit grant off' }
    $patch = @{ web = @{
            homePageUrl           = $web.homePageUrl
            logoutUrl             = $web.logoutUrl
            redirectUris          = @(@($redirects) + $RedirectUri | Select-Object -Unique)
            implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false }
        }
    }
    Invoke-Change 'Redirect URI, no implicit grant' ($changes -join '; ') { Invoke-Graph PATCH "applications/$($app.id)" $patch } | Out-Null
}

$existingRoles = @($app.appRoles)
$missingRoles = @($MsxAppRoles | Where-Object { $_.value -notin @($existingRoles | ForEach-Object value) })
if (-not $missingRoles.Count) {
    Write-Result 'App roles MSX.*' 'ok'
} else {
    $roles = @($existingRoles | ForEach-Object {
            @{ id = $_.id; value = $_.value; displayName = $_.displayName; description = $_.description
                allowedMemberTypes = @($_.allowedMemberTypes); isEnabled = $_.isEnabled }
        })
    $roles += @($missingRoles | ForEach-Object {
            @{ id = [guid]::NewGuid().ToString(); value = $_.value; displayName = $_.displayName; description = $_.description
                allowedMemberTypes = @('User'); isEnabled = $true }
        })
    Invoke-Change 'App roles MSX.*' "add $(($missingRoles | ForEach-Object value) -join ', ')" {
        Invoke-Graph PATCH "applications/$($app.id)" @{ appRoles = $roles }
    } | Out-Null
}

# requiredResourceAccess: keep every existing entry, add the missing delegated scopes.
$access = @(@($app.requiredResourceAccess) | Where-Object { $_ } | ForEach-Object {
        @{ resourceAppId = $_.resourceAppId
            resourceAccess = @(@($_.resourceAccess) | ForEach-Object { @{ id = $_.id; type = $_.type } }) }
    })
$added = @()
$wanted = @(@{ AppId = $GraphAppId; Scopes = $graphScopeIds })
if ($defenderSp) { $wanted += @{ AppId = $defenderSp.appId; Scopes = $defenderScopeIds } }
foreach ($api in $wanted) {
    $entry = $access | Where-Object { $_.resourceAppId -eq $api.AppId } | Select-Object -First 1
    if (-not $entry) {
        $entry = @{ resourceAppId = $api.AppId; resourceAccess = @() }
        $access += $entry
    }
    foreach ($scope in $api.Scopes) {
        if (-not ($entry.resourceAccess | Where-Object { $_.id -eq $scope.Id -and $_.type -eq 'Scope' })) {
            $entry.resourceAccess += @{ id = $scope.Id; type = 'Scope' }
            $added += $scope.Name
        }
    }
}
if (-not $added.Count) {
    Write-Result 'Delegated permissions' 'ok'
} else {
    Invoke-Change 'Delegated permissions' "add $($added -join ', ')" {
        Invoke-Graph PATCH "applications/$($app.id)" @{ requiredResourceAccess = $access }
    } | Out-Null
}
if (-not $defenderSp) {
    Write-Result 'Defender permissions' 'skipped' '-SkipDefender: run again once Defender for Endpoint is set up'
}

# The app roles as saved (new ones have IDs only after the update above).
$app = Invoke-Graph GET "applications/$($app.id)?`$select=id,appRoles"
$pilotRoleId = (@($app.appRoles) | Where-Object { $_.value -eq $PilotAppRole } | Select-Object -First 1).id

# --- Enterprise app and admin consent ----------------------------------------------------------

$msxSp = @(Get-GraphAll ("servicePrincipals?$(Format-Filter "appId eq '$ClientId'")" + '&$select=id,appId')) |
    Select-Object -First 1
if ($msxSp) {
    Write-Result 'Enterprise app (service principal)' 'ok'
} else {
    $msxSp = Invoke-Change 'Enterprise app (service principal)' 'create' {
        Invoke-Graph POST 'servicePrincipals' @{ appId = "$ClientId" }
    }
}

function Set-AdminConsent([string]$Api, $ResourceSp, [string[]]$Names) {
    $step = "Admin consent: $Api"
    if (-not $msxSp) { Write-Result $step $Pending "grant $($Names -join ' ') once the enterprise app exists"; return }
    $grants = @(Get-GraphAll "oauth2PermissionGrants?$(Format-Filter "clientId eq '$($msxSp.id)'")")
    $grant = $grants | Where-Object { $_.consentType -eq 'AllPrincipals' -and $_.resourceId -eq $ResourceSp.id } |
        Select-Object -First 1
    if (-not $grant) {
        Invoke-Change $step "grant $($Names -join ' ')" {
            Invoke-Graph POST 'oauth2PermissionGrants' @{
                clientId = $msxSp.id; consentType = 'AllPrincipals'; resourceId = $ResourceSp.id; scope = ($Names -join ' ')
            }
        } | Out-Null
        return
    }
    $granted = @("$($grant.scope)".Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
    $missing = @($Names | Where-Object { $_ -notin $granted })
    if (-not $missing.Count) { Write-Result $step 'ok'; return }
    Invoke-Change $step "add $($missing -join ' ')" {
        Invoke-Graph PATCH "oauth2PermissionGrants/$($grant.id)" @{ scope = (@($granted) + $missing) -join ' ' }
    } | Out-Null
}

Set-AdminConsent 'Microsoft Graph' $graphSp $GraphScopes
if ($defenderSp) { Set-AdminConsent 'Defender for Endpoint' $defenderSp $DefenderScopes }

# --- Accounts ----------------------------------------------------------------------------------

$licensing = [bool]$LicenseSku.Count
$pilot = Get-OrCreateUser $PilotUpn 'MSX pilot' $licensing
$testUser = Get-OrCreateUser $TestUserUpn 'MSX pilot blocked test user' $licensing
$healthyUser = if ($HealthyUserUpn) { Get-OrCreateUser $HealthyUserUpn 'MSX pilot healthy test user' $licensing }

if ($pilot) {
    $assigned = @(Get-GraphAll "roleManagement/directory/roleAssignments?$(Format-Filter "principalId eq '$($pilot.id)'")")
    foreach ($name in $PilotDirectoryRoles.Keys) {
        $roleId = $PilotDirectoryRoles[$name]
        if ($assigned | Where-Object { $_.roleDefinitionId -eq $roleId -and $_.directoryScopeId -eq '/' }) {
            Write-Result "Role $name for $PilotUpn" 'ok'
        } else {
            Invoke-Change "Role $name for $PilotUpn" 'assign, tenant-wide' {
                Invoke-Graph POST 'roleManagement/directory/roleAssignments' @{
                    principalId = $pilot.id; roleDefinitionId = $roleId; directoryScopeId = '/'
                }
            } | Out-Null
        }
    }
} else {
    Write-Result "Roles for $PilotUpn" $Pending "assign $($PilotDirectoryRoles.Keys -join ', ') once the account exists"
}

if ($pilot -and $msxSp -and $pilotRoleId) {
    $holders = @(Get-GraphAll "servicePrincipals/$($msxSp.id)/appRoleAssignedTo")
    if ($holders | Where-Object { $_.principalId -eq $pilot.id -and $_.appRoleId -eq $pilotRoleId }) {
        Write-Result "App role $PilotAppRole for $PilotUpn" 'ok'
    } else {
        Invoke-Change "App role $PilotAppRole for $PilotUpn" 'assign' {
            Invoke-Graph POST "servicePrincipals/$($msxSp.id)/appRoleAssignedTo" @{
                principalId = $pilot.id; resourceId = $msxSp.id; appRoleId = $pilotRoleId
            }
        } | Out-Null
    }
} else {
    Write-Result "App role $PilotAppRole for $PilotUpn" $Pending 'assign once the account, enterprise app and role exist'
}

# --- Test users' group -------------------------------------------------------------------------

$testUsers = @(@($testUser, $healthyUser) | Where-Object { $_ })
$group = @(Get-GraphAll ("groups?$(Format-Filter "displayName eq '$TestGroupName'")" + '&$select=id,displayName')) |
    Select-Object -First 1
if ($group) {
    Write-Result "Group '$TestGroupName'" 'ok'
} else {
    $group = Invoke-Change "Group '$TestGroupName'" 'create a security group' {
        Invoke-Graph POST 'groups' @{
            displayName = $TestGroupName; mailNickname = $TestGroupNickname; mailEnabled = $false; securityEnabled = $true
            description = 'msx pilot test users: the Intune MDM user scope.'
        }
    }
}
if ($group) {
    $members = @(Get-GraphAll "groups/$($group.id)/members?`$select=id" | ForEach-Object id)
    foreach ($user in $testUsers) {
        if ($user.id -in $members) {
            Write-Result "$($user.userPrincipalName) in '$TestGroupName'" 'ok'
        } else {
            Invoke-Change "$($user.userPrincipalName) in '$TestGroupName'" 'add' {
                Invoke-Graph POST "groups/$($group.id)/members/`$ref" @{ '@odata.id' = "$Graph/directoryObjects/$($user.id)" }
            } | Out-Null
        }
    }
} elseif ($testUsers.Count) {
    Write-Result "Test users in '$TestGroupName'" $Pending 'add them once the group exists'
}

# --- Licences ----------------------------------------------------------------------------------

$skus = @(Get-GraphAll 'subscribedSkus?$select=skuId,skuPartNumber,prepaidUnits,consumedUnits')
if (-not $licensing) {
    $free = @($skus | Where-Object { $_.prepaidUnits.enabled -gt $_.consumedUnits } |
            ForEach-Object { "$($_.skuPartNumber) ($($_.prepaidUnits.enabled - $_.consumedUnits) free)" })
    $list = if ($free.Count) { $free -join ', ' } else { 'none yet: start the trials first' }
    Write-Result 'Licences' 'skipped' "pass -LicenseSku; SKUs with free units: $list"
} else {
    $chosen = @()
    foreach ($part in $LicenseSku) {
        $sku = $skus | Where-Object { $_.skuPartNumber -eq $part } | Select-Object -First 1
        if ($sku) { $chosen += $sku } else { Write-Result "Licence $part" 'failed' 'not in this tenant' }
    }
    $licensees = @(@($pilot) + $testUsers | Where-Object { $_ })
    foreach ($user in $licensees) {
        $have = @($user.assignedLicenses | ForEach-Object skuId)
        $add = @($chosen | Where-Object { $_.skuId -notin $have })
        if (-not $add.Count) { Write-Result "Licences for $($user.userPrincipalName)" 'ok'; continue }
        Invoke-Change "Licences for $($user.userPrincipalName)" "add $(($add | ForEach-Object skuPartNumber) -join ', ')" {
            Invoke-Graph POST "users/$($user.id)/assignLicense" @{
                addLicenses = @($add | ForEach-Object { @{ skuId = $_.skuId; disabledPlans = @() } }); removeLicenses = @()
            }
        } | Out-Null
    }
}

# --- Conditional Access: a compliant device, for the test user only ----------------------------

$securityDefaults = Invoke-Graph GET 'policies/identitySecurityDefaultsEnforcementPolicy'
if ($securityDefaults.isEnabled) {
    Write-Result 'Conditional Access policy' 'skipped' ("security defaults are on, and Conditional Access can't be " +
        'used with them. Turning them off is a tenant-wide decision, so the script leaves it to you.')
} elseif (-not $testUser) {
    Write-Result 'Conditional Access policy' $Pending "create '$CaPolicyName' once $TestUserUpn exists"
} else {
    $policy = Get-GraphAll 'identity/conditionalAccess/policies' | Where-Object { $_.displayName -eq $CaPolicyName } |
        Select-Object -First 1
    if ($policy) {
        $scoped = (@($policy.conditions.users.includeUsers) -join ',') -eq $testUser.id
        $compliant = @($policy.grantControls.builtInControls) -contains 'compliantDevice'
        if ($scoped -and $compliant) {
            Write-Result 'Conditional Access policy' 'ok' "state: $($policy.state)"
        } else {
            Write-Result 'Conditional Access policy' 'failed' "'$CaPolicyName' exists but isn't scoped to $TestUserUpn alone with a compliant-device grant. Left as is."
        }
    } else {
        Invoke-Change 'Conditional Access policy' "create '$CaPolicyName' ($ConditionalAccessState), for $TestUserUpn only" {
            Invoke-Graph POST 'identity/conditionalAccess/policies' @{
                displayName   = $CaPolicyName
                state         = $ConditionalAccessState
                conditions    = @{
                    clientAppTypes = @('all')
                    applications   = @{ includeApplications = @('All') }
                    users          = @{ includeUsers = @($testUser.id); excludeUsers = @($me.id) }
                }
                grantControls = @{ operator = 'OR'; builtInControls = @('compliantDevice') }
            }
        } | Out-Null
    }
}

# --- What's left for a person ------------------------------------------------------------------

Write-Result 'Intune MDM user scope' 'manual' "set it to Some: '$TestGroupName' (no documented Graph method)"
Write-Result 'Defender' 'manual' ("the pilot account's Defender roles (view data: security operations, vulnerability " +
    "management), Defender's Intune connection, and onboarding the VMs")
Write-Result 'Test VMs' 'manual' "Entra join each Windows 11 VM as its test user ($TestUserUpn for the blocked user's laptop)"
Write-Result 'msx' 'manual' "sign in at $PortalUrl, then to Microsoft as $PilotUpn"

$failed = @($script:Results | Where-Object Outcome -eq 'failed')
Write-Host ''
if ($failed.Count) {
    Write-Host "$($failed.Count) step(s) failed; fix them and run this again (it skips what's done)." -ForegroundColor Red
    exit 1
}
Write-Host $(if ($DryRun) { 'Dry run finished: run without -DryRun to make these changes.' } else { 'Done.' })
