<#
.SYNOPSIS
    Plans, applies or destroys one stack, or all of them in order, through LibreDevOpsHelpers.

.DESCRIPTION
    Runs one Terraform operation over the stacks under stacks/, the way the libre-devops/terraform-azure
    action does it: format, validate, tflint and trivy before a plan, the Conftest policies against it,
    and the state account's firewall opened to this machine for the run and shut again afterwards.
    `ldo-siem plan`, `apply` and `destroy` call this, with the settings kept for the environment.

    Sign in first with the Azure CLI (az login), and say where the state is kept:
    TFSTATE_RESOURCE_GROUP, TFSTATE_STORAGE_ACCOUNT and TFSTATE_BLOB_CONTAINER.

.PARAMETER Operation
    plan, apply or destroy. An apply or a destroy shows its plan and then carries it out without a
    second question.

.PARAMETER Stack
    all, or one stack by its folder's name, with or without the number (platform or 01-platform), or
    several with commas between them. all takes every folder that holds Terraform. Whatever is chosen is
    taken in the folders' order, and in reverse for a destroy.

.PARAMETER Workspace
    The environment, which is the Terraform workspace: dev, tst, uat, ppd or prd.

.PARAMETER StateKeyPrefix
    What every state key starts with. Each stack's key is <prefix>-stacks-<folder>.tfstate.

.PARAMETER ConftestPoliciesPath
    A folder of Rego policies to check each plan against. Unset, the LDO_CONFTEST_POLICIES
    environment variable is used, and failing that the policies the action uses are cloned from
    libre-devops/terraform-rego-policies for the run. Conftest is skipped, with a warning, when it is
    not installed.

.PARAMETER PrintOnly
    Print the stacks in the order they would be taken, and stop. Nothing is signed in to or changed.

.EXAMPLE
    ./scripts/Invoke-Stack.ps1 -Operation plan -Stack platform

.EXAMPLE
    ./scripts/Invoke-Stack.ps1 -Operation destroy -Stack all -PrintOnly
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('plan', 'apply', 'destroy')][string]$Operation,
    [ValidateNotNullOrEmpty()][string]$Stack = 'all',
    [ValidateNotNullOrEmpty()][string]$Workspace = 'dev',
    [ValidateNotNullOrEmpty()][string]$StateKeyPrefix = 'siembiosis',
    [string]$ConftestPoliciesPath = $env:LDO_CONFTEST_POLICIES,
    [switch]$PrintOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$stacksRoot = Join-Path $repoRoot 'stacks'

# The folders' numbers are the order. One that is only a README yet is passed over.
$built = @(Get-ChildItem -Path $stacksRoot -Directory |
        Where-Object { Test-Path -Path (Join-Path $_.FullName '*.tf') } |
        Sort-Object -Property Name)
$wanted = @($Stack -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$chosen = @(if ($Stack -eq 'all') { $built }
    else { $built | Where-Object { $_.Name -in $wanted -or ($_.Name -replace '^\d+-', '') -in $wanted } })
$missing = @(if ($Stack -ne 'all') {
        $wanted | Where-Object { $name = $_; -not ($built | Where-Object { $_.Name -eq $name -or ($_.Name -replace '^\d+-', '') -eq $name }) }
    })
if ($chosen.Count -eq 0 -or $missing.Count -gt 0) {
    throw "There is no stack $(if ($missing) { $missing -join ', ' } else { $Stack }) to $Operation. The stacks that hold Terraform are: $($built.Name -join ', ')."
}

# A later stack reads an earlier one, so a destroy goes the other way round.
if ($Operation -eq 'destroy') { [array]::Reverse($chosen) }

if ($PrintOnly) {
    Write-Output "$Operation, workspace ${Workspace}: $($chosen.Name -join ', ')"
    return
}

$resourceGroup = $env:TFSTATE_RESOURCE_GROUP
$storageAccount = $env:TFSTATE_STORAGE_ACCOUNT
$container = $env:TFSTATE_BLOB_CONTAINER
if (-not ($resourceGroup -and $storageAccount -and $container)) {
    throw 'Set TFSTATE_RESOURCE_GROUP, TFSTATE_STORAGE_ACCOUNT and TFSTATE_BLOB_CONTAINER: where the state is kept.'
}

Import-Module LibreDevOpsHelpers -Force
Set-LdoLogFormat -Format Text
Set-LdoTraceContext -Generate
Clear-LdoFinding

$tflintConfig = Join-Path $repoRoot '.tflint.hcl'
$folders = @($chosen.FullName)
$firewallOpened = $false
$policiesClone = $null
try {
    # The policies each plan is checked against: a folder given, or the ones the action uses.
    $policies = $null
    if ($Operation -ne 'destroy') {
        if (-not (Get-Command conftest -ErrorAction SilentlyContinue)) {
            Write-LdoLog -Level WARN -Message 'conftest is not installed, so the plans are not checked against the Rego policies.'
        }
        elseif ($ConftestPoliciesPath) {
            $policies = (Resolve-Path -LiteralPath $ConftestPoliciesPath).Path
        }
        else {
            $policiesClone = Join-Path ([System.IO.Path]::GetTempPath()) ('ldo-conftest-policies-' + [guid]::NewGuid())
            & git clone --quiet --depth 1 --branch main https://github.com/libre-devops/terraform-rego-policies.git $policiesClone
            if ($LASTEXITCODE -ne 0) { throw 'Could not clone the Conftest policies from libre-devops/terraform-rego-policies.' }
            $policies = Join-Path $policiesClone 'policies'
        }
    }

    # The state account refuses every address but the ones it is told. This adds this machine's for
    # the run, and the finally block takes it away again whatever happens. A new rule takes up to a
    # minute to apply, and until then the account answers 403 AuthorizationFailure, so wait before
    # the first init and let each init try again.
    Add-LdoStorageCurrentIpRule -ResourceGroup $resourceGroup -StorageAccountName $storageAccount
    $firewallOpened = $true
    Write-LdoLog -Level INFO -Message 'Waiting 30 seconds for the state account to apply the new rule.'
    Start-Sleep -Seconds 30

    foreach ($path in $folders) {
        $name = Split-Path -Leaf $path
        Write-LdoLog -Level INFO -Message "Stack: $name"

        # A plan an earlier run left here would be scanned by trivy as if it were the code.
        Get-ChildItem -LiteralPath $path -File -Filter 'tfplan*' | Remove-Item -Force
        Invoke-LdoTerraformFmtCheck -CodePath $path

        # No -upgrade, so init keeps to the stack's committed lock file.
        foreach ($attempt in 1..4) {
            try {
                Invoke-LdoTerraformInit -CodePath $path -CreateBackendKey -BackendKeyPrefix $StateKeyPrefix -InitArgs @(
                    '-reconfigure',
                    "-backend-config=resource_group_name=$resourceGroup",
                    "-backend-config=storage_account_name=$storageAccount",
                    "-backend-config=container_name=$container"
                )
                break
            }
            catch {
                if ($attempt -eq 4) { throw }
                Write-LdoLog -Level WARN -Message "terraform init failed (attempt $attempt of 4): the state account may not have applied the rule yet. Trying again in 30 seconds."
                Start-Sleep -Seconds 30
            }
        }
        Invoke-LdoTerraformWorkspaceSelect -CodePath $path -WorkspaceName $Workspace
        Invoke-LdoTerraformValidate -CodePath $path

        if ($Operation -eq 'destroy') {
            Invoke-LdoTerraformPlanDestroy -CodePath $path
            Invoke-LdoTerraformDestroy -CodePath $path -SkipApprove
            continue
        }

        Invoke-LdoTfLint -CodePath $path -ConfigFile $tflintConfig
        Invoke-LdoTrivy -CodePath $path
        Invoke-LdoTerraformPlan -CodePath $path
        $planJson = Convert-LdoTerraformPlanToJson -CodePath $path -PassThru
        if ($policies) {
            Invoke-LdoConftest -PlanJsonPath $planJson -PolicyPath $policies
        }
        Show-LdoFindingsSummary

        if ($Operation -eq 'apply') {
            Invoke-LdoTerraformApply -CodePath $path -SkipApprove
        }
    }
}
finally {
    if ($firewallOpened) {
        Remove-LdoStorageCurrentIpRule -ResourceGroup $resourceGroup -StorageAccountName $storageAccount
    }
    # Each stack folder is left as the offline checks expect it. No plan: a plan's JSON can hold
    # sensitive values in plain text. No remote backend settings or selected workspace: `just check`
    # would try to reach the state through the firewall shut above. The state itself is untouched.
    foreach ($path in $folders) {
        Get-ChildItem -LiteralPath $path -File -Filter 'tfplan*' -ErrorAction SilentlyContinue | Remove-Item -Force
        foreach ($cached in 'terraform.tfstate', 'environment') {
            Remove-Item -LiteralPath (Join-Path $path ".terraform/$cached") -Force -ErrorAction SilentlyContinue
        }
    }
    if ($policiesClone -and (Test-Path $policiesClone)) {
        Remove-Item -LiteralPath $policiesClone -Recurse -Force -ErrorAction SilentlyContinue
    }
}
