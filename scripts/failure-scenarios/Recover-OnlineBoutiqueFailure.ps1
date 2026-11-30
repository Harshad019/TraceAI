[CmdletBinding()]
param(
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$LocalOrchestratorRunId,

    [string]$MilestonePath
)

$ErrorActionPreference = 'Stop'
$statePath = Join-Path $env:TEMP 'lightrca-online-boutique-failure-state.json'

function Write-LightrcaMilestone([string]$Event, [hashtable]$Data = @{}) {
    if (-not $LocalOrchestratorRunId -or -not $MilestonePath) { return }
    $entry = @{ run_id = $LocalOrchestratorRunId; event = $Event; timestamp = [DateTimeOffset]::UtcNow.ToString('o') }
    foreach ($key in $Data.Keys) { $entry[$key] = $Data[$key] }
    $line = ($entry | ConvertTo-Json -Compress -Depth 6) + "`n"
    [System.IO.File]::AppendAllText($MilestonePath, $line, [System.Text.UTF8Encoding]::new($false))
}
if (-not (Test-Path -LiteralPath $statePath)) {
    Write-Host 'No saved LightRCA failure-scenario state exists; nothing to recover.'
    return
}

$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$context = (& kubectl config current-context).Trim()
if ($LASTEXITCODE -ne 0 -or $context -ne $state.context) {
    throw 'Recorded Kubernetes context is not active; refusing to change resources in another context.'
}
if ($state.context -ne 'docker-desktop' -or $state.namespace -ne 'default') {
    throw 'Saved state is outside the expected cluster/namespace; saved state was retained.'
}

if ($state.kind -eq 'deployment') {
    if ($state.name -notin @('productcatalogservice', 'cartservice', 'checkoutservice', 'paymentservice', 'recommendationservice', 'currencyservice') -or [int]$state.replicas -lt 1) {
        throw 'Saved deployment recovery target is invalid; saved state was retained.'
    }
    & kubectl scale deployment $state.name -n $state.namespace ("--replicas={0}" -f $state.replicas) --request-timeout=10s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'Deployment restore failed; saved recovery state was retained.' }
    & kubectl rollout status deployment/$($state.name) -n $state.namespace --timeout=120s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'Deployment readiness is not confirmed; saved recovery state was retained.' }
    $deploymentJson = & kubectl get deployment $state.name -n $state.namespace -o json --request-timeout=5s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'Could not independently inspect restored deployment readiness; saved recovery state was retained.' }
    $deployment = $deploymentJson | ConvertFrom-Json
    $desired = [int]$deployment.spec.replicas
    $ready = if ($null -ne $deployment.status.readyReplicas) { [int]$deployment.status.readyReplicas } else { 0 }
    $available = if ($null -ne $deployment.status.availableReplicas) { [int]$deployment.status.availableReplicas } else { 0 }
    if ($desired -ne [int]$state.replicas -or $ready -ne [int]$state.replicas -or $available -ne [int]$state.replicas) {
        throw 'Original desired, Ready, and available replica counts do not match; saved recovery state was retained.'
    }
} elseif ($state.kind -eq 'networkpolicy') {
    if ($state.name -ne 'lightrca-demo-frontend-network-test') {
        throw 'Saved NetworkPolicy recovery target is invalid; saved state was retained.'
    }
    & kubectl delete networkpolicy $state.name -n $state.namespace --ignore-not-found --request-timeout=10s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'NetworkPolicy removal failed; saved recovery state was retained.' }
    & kubectl rollout status deployment/frontend -n $state.namespace --timeout=120s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'Frontend readiness is not confirmed; saved recovery state was retained.' }
    & kubectl rollout status deployment/productcatalogservice -n $state.namespace --timeout=120s "--context=$($state.context)"
    if ($LASTEXITCODE -ne 0) { throw 'Product Catalog readiness is not confirmed; saved recovery state was retained.' }
} else {
    throw 'Unknown saved scenario type; saved state was retained.'
}

Remove-Item -LiteralPath $statePath -Force
Write-LightrcaMilestone 'recovery_verified' @{
    deployment = $state.name; desired_replicas = $desired
    ready_replicas = $ready; available_replicas = $available
}
Write-Host 'Recovery completed; the original replica count was restored or the temporary NetworkPolicy was removed.'
