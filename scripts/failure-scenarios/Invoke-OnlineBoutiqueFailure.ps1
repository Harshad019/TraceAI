[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('ProductCatalog', 'Cart', 'Checkout', 'Payment', 'Recommendation', 'Currency', 'FrontendNetwork')]
    [string]$Scenario,

    [ValidateSet('default')]
    [string]$Namespace = 'default',

    [ValidateRange(60, 180)]
    [int]$DurationSeconds = 90,

    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId,

    [string]$MilestonePath,

    # Used only by the local LightRCA API after a single-use browser
    # confirmation. All Kubernetes and collector preflight checks still run.
    [switch]$LocalOrchestratorConfirmed,

    # Diagnostic-only handshake check; exits before any preflight or workload action.
    [switch]$HandshakeOnly
)

# This is an entry handshake, not evidence that the scenario ran. Emit it before
# any host, kubectl, or other preflight checks so an early script failure is
# distinguishable from a process that never entered this file.
if ($RunId -and $MilestonePath) {
    try {
        $entry = @{
            run_id = $RunId
            event = 'script_entry'
            timestamp = [DateTimeOffset]::UtcNow.ToString('o')
        }
        $line = ($entry | ConvertTo-Json -Compress -Depth 4) + "`n"
        [System.IO.File]::AppendAllText($MilestonePath, $line, [System.Text.UTF8Encoding]::new($false))
    } catch {
        [Console]::Error.WriteLine("Failure runner could not write its entry handshake: $($_.Exception.Message)")
        exit 1
    }
}

# Deliberately return immediately after the entry handshake. This mode is not
# used by the Failure Injection Center and never performs kubectl or recovery.
if ($HandshakeOnly) { exit 0 }

# PowerShell can otherwise finish a -File invocation with a success-looking
# status after some terminating startup/preflight errors. Preserve useful error
# text and force a nonzero process result; errors within the scenario's try
# still unwind through its finally recovery block.
trap {
    [Console]::Error.WriteLine("Failure runner error: $($_.ToString())")
    exit 1
}

$ErrorActionPreference = 'Stop'
$statePath = Join-Path $env:TEMP 'lightrca-online-boutique-failure-state.json'
$deploymentByScenario = @{
    ProductCatalog = 'productcatalogservice'
    Cart = 'cartservice'
    Checkout = 'checkoutservice'
    Payment = 'paymentservice'
    Recommendation = 'recommendationservice'
    Currency = 'currencyservice'
}
$policyName = 'lightrca-demo-frontend-network-test'
$manifestPath = Join-Path $env:TEMP ("lightrca-netpol-{0}.yaml" -f [guid]::NewGuid())

function Write-LightrcaMilestone([string]$Event, [hashtable]$Data = @{}) {
    if (-not $RunId -or -not $MilestonePath) { return }
    $entry = @{ run_id = $RunId; event = $Event; timestamp = [DateTimeOffset]::UtcNow.ToString('o') }
    foreach ($key in $Data.Keys) { $entry[$key] = $Data[$key] }
    $line = ($entry | ConvertTo-Json -Compress -Depth 6) + "`n"
    [System.IO.File]::AppendAllText($MilestonePath, $line, [System.Text.UTF8Encoding]::new($false))
}

function Invoke-KubectlText([string[]]$KubectlArgs) {
    if ($script:activeContext) { $KubectlArgs += "--context=$script:activeContext" }
    $result = & kubectl @KubectlArgs
    if ($LASTEXITCODE -ne 0) { throw 'kubectl command failed; no further action was attempted.' }
    return ($result -join "`n").Trim()
}

function Invoke-KubectlJson([string[]]$KubectlArgs) {
    $raw = Invoke-KubectlText $KubectlArgs
    return $raw | ConvertFrom-Json
}

function Assert-ReadyDeployment([string]$Name) {
    $deployment = Invoke-KubectlJson @('get', 'deployment', $Name, '-n', $Namespace, '-o', 'json', '--request-timeout=5s')
    $replicas = [int]$deployment.spec.replicas
    $available = 0
    if ($null -ne $deployment.status.availableReplicas) {
        $available = [int]$deployment.status.availableReplicas
    }
    if ($deployment.spec.selector.matchLabels.app -ne $Name) {
        throw "Deployment $Name does not use the expected app label; refusing to inject a fault."
    }
    if ($replicas -lt 1 -or $available -ne $replicas) {
        throw "Deployment $Name is not fully available; refusing to inject a fault."
    }
    return $replicas
}

function Assert-ReadyPods($PodList, [string]$Label) {
    $ready = @($PodList.items | Where-Object {
        $_.status.phase -eq 'Running' -and
        @($_.status.containerStatuses).Count -gt 0 -and
        @($_.status.containerStatuses | Where-Object { -not $_.ready }).Count -eq 0
    })
    if ($ready.Count -eq 0) { throw "No Ready pods found for $Label; no fault was injected." }
}

function Assert-CollectorRunning {
    try {
        $collector = Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
            Where-Object { $_.CommandLine -match '(^|\s)(-m\s+)?collector\.main(\s|$)' } |
            Select-Object -First 1
    } catch {
        throw 'Could not verify the local collector process; refusing to inject a fault without a collection path.'
    }
    if (-not $collector) {
        throw 'No local python -m collector.main process was found; start the documented collector separately before fault injection.'
    }
}

if (-not (Get-Command kubectl -ErrorAction SilentlyContinue)) { throw 'kubectl is not available on PATH.' }
Write-LightrcaMilestone 'runner_started' @{ scenario = $Scenario; duration_seconds = $DurationSeconds }
if (Test-Path -LiteralPath $statePath) { throw 'A previous scenario state exists. Run Recover-OnlineBoutiqueFailure.ps1 first.' }
$context = Invoke-KubectlText @('config', 'current-context')
if ($context -ne 'docker-desktop') { throw 'Current context is not docker-desktop; no context was changed.' }
$script:activeContext = $context

# A new scenario cannot begin until ProductCatalog is currently healthy. This
# catches an incomplete prior recovery even if its temporary state was removed.
$null = Assert-ReadyDeployment 'productcatalogservice'
Assert-CollectorRunning

$state = @{ context = $context; namespace = $Namespace; scenario = $Scenario }
if ($deploymentByScenario.ContainsKey($Scenario)) {
    $deploymentName = $deploymentByScenario[$Scenario]
    $state.kind = 'deployment'
    $state.name = $deploymentName
    $state.replicas = Assert-ReadyDeployment $deploymentName
    $canPatchScale = Invoke-KubectlText @('auth', 'can-i', 'patch', 'deployments/scale', '-n', $Namespace)
    if ($canPatchScale -ne 'yes') { throw "Missing permission to scale $deploymentName; no fault was injected." }
} else {
    $frontend = Invoke-KubectlJson @('get', 'pods', '-n', $Namespace, '-l', 'app=frontend', '-o', 'json', '--request-timeout=5s')
    $catalog = Invoke-KubectlJson @('get', 'pods', '-n', $Namespace, '-l', 'app=productcatalogservice', '-o', 'json', '--request-timeout=5s')
    Assert-ReadyPods $frontend 'frontend'
    Assert-ReadyPods $catalog 'productcatalogservice'
    $catalogIps = @($catalog.items | Where-Object {
        $_.status.phase -eq 'Running' -and $_.status.podIP
    } | ForEach-Object { $_.status.podIP } | Select-Object -Unique)
    if ($catalogIps.Count -eq 0 -or @($catalogIps | Where-Object { $_ -notmatch '^\d{1,3}(\.\d{1,3}){3}$' }).Count -gt 0) {
        throw 'Product Catalog pod IPv4 addresses are unavailable; no NetworkPolicy was applied.'
    }
    $existingPolicies = Invoke-KubectlJson @('get', 'networkpolicies', '-n', $Namespace, '-o', 'json', '--request-timeout=5s')
    if (@($existingPolicies.items | Where-Object { $_.spec.policyTypes -contains 'Egress' }).Count -gt 0) {
        throw 'Existing egress NetworkPolicies require review; refusing to risk changing frontend network behavior.'
    }
    $existing = Invoke-KubectlText @('get', 'networkpolicy', $policyName, '-n', $Namespace, '-o', 'name', '--ignore-not-found', '--request-timeout=5s')
    if ($existing) { throw 'The temporary NetworkPolicy name is already in use; refusing to overwrite it.' }
    $canCreate = Invoke-KubectlText @('auth', 'can-i', 'create', 'networkpolicies', '-n', $Namespace)
    $canDelete = Invoke-KubectlText @('auth', 'can-i', 'delete', 'networkpolicies', '-n', $Namespace)
    $canList = Invoke-KubectlText @('auth', 'can-i', 'list', 'networkpolicies', '-n', $Namespace)
    if ($canCreate -ne 'yes' -or $canDelete -ne 'yes' -or $canList -ne 'yes') {
        throw 'Missing permission to create and remove the temporary NetworkPolicy; no fault was injected.'
    }
    $state.kind = 'networkpolicy'
    $state.name = $policyName
}

Write-Host "Scenario: $Scenario; only namespace $Namespace will be affected for up to $DurationSeconds seconds."
$expectedEffect = switch ($Scenario) {
    'ProductCatalog' { 'ProductCatalogService will be unavailable; product listing/detail requests may fail. Other deployments remain unchanged.' }
    'Cart' { 'Only cartservice will be scaled to zero; redis-cart stays running. Cart-dependent frontend requests can fail during page rendering, before Add to Cart, as well as in Open Cart. This does not demonstrate a Redis outage.' }
    'Checkout' { 'CheckoutService will be unavailable; submitting checkout may fail. Other deployments remain unchanged.' }
    'Payment' { 'PaymentService will be unavailable; payment/checkout submission may fail. Other deployments remain unchanged.' }
    'Recommendation' { 'RecommendationService will be unavailable; product recommendation requests from frontend will fail. Other deployments remain unchanged.' }
    'Currency' { 'CurrencyService will be unavailable; product price conversion and currency selection in Online Boutique will fail. Other deployments remain unchanged.' }
    'FrontendNetwork' { 'A temporary egress policy will block frontend access to current ProductCatalog pod IPs; catalog-dependent requests may fail. Enforcement depends on the CNI.' }
}
Write-Host "Expected user-visible effect: $expectedEffect"
Write-Host 'The local collector must remain running. The bounded window allows at least two 30-second collection intervals; it does not prove records were stored.'
$targetReplicas = if ($state.kind -eq 'deployment') { $state.replicas } else { 'not applicable' }
Write-Host "Preflight: ProductCatalogService Ready; target=$($state.name); original replicas=$targetReplicas; collector process found."
$confirmation = if ($LocalOrchestratorConfirmed) {
    "INJECT $Scenario"
} else {
    Read-Host "Type INJECT $Scenario to proceed"
}
if ($confirmation -cne "INJECT $Scenario") {
    Write-LightrcaMilestone 'scenario_not_activated' @{ reason = 'confirmation_not_received' }
    Write-Host 'Cancelled; no fault was injected.'
    return
}

$state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
try {
    if ($state.kind -eq 'deployment') {
        Invoke-KubectlText @('scale', 'deployment', $state.name, '-n', $Namespace, '--replicas=0', '--request-timeout=10s') | Out-Null
        Write-LightrcaMilestone 'target_scaled_down' @{ deployment = $state.name; requested_replicas = 0 }
        Invoke-KubectlText @('wait', '--for=delete', 'pod', '-l', "app=$($state.name)", '-n', $Namespace, '--timeout=25s') | Out-Null
        $faultDeployment = Invoke-KubectlJson @('get', 'deployment', $state.name, '-n', $Namespace, '-o', 'json', '--request-timeout=5s')
        $faultDesired = [int]$faultDeployment.spec.replicas
        $faultReady = if ($null -ne $faultDeployment.status.readyReplicas) { [int]$faultDeployment.status.readyReplicas } else { 0 }
        $faultAvailable = if ($null -ne $faultDeployment.status.availableReplicas) { [int]$faultDeployment.status.availableReplicas } else { 0 }
        if ($faultDesired -ne 0 -or $faultReady -ne 0 -or $faultAvailable -ne 0) {
            throw 'Target deployment did not reach an independently observed zero-ready/unavailable state.'
        }
        Write-LightrcaMilestone 'target_unavailable' @{
            deployment = $state.name; desired_replicas = $faultDesired
            ready_replicas = $faultReady; available_replicas = $faultAvailable
        }
        $faultTimer = [System.Diagnostics.Stopwatch]::StartNew()
        Write-LightrcaMilestone 'fault_activated' @{ deployment = $state.name }
    } else {
        @"
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: $policyName
  namespace: $Namespace
spec:
  podSelector:
    matchLabels:
      app: frontend
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
$($catalogIps | ForEach-Object { "        - $_/32" } | Out-String)
"@ | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        Invoke-KubectlText @('apply', '-f', $manifestPath, '--request-timeout=10s') | Out-Null
    }
    Write-Host "Fault is active. Perform the matching browser/API action now; automatic recovery starts after $DurationSeconds seconds of confirmed unavailability."
    if ($state.kind -eq 'deployment') {
        while ($faultTimer.Elapsed.TotalSeconds -lt $DurationSeconds) { Start-Sleep -Milliseconds 250 }
        $faultTimer.Stop()
        Write-LightrcaMilestone 'duration_completed' @{
            deployment = $state.name; requested_duration_seconds = $DurationSeconds
            measured_outage_seconds = [Math]::Round($faultTimer.Elapsed.TotalSeconds, 3)
        }
    } else {
        # The local API does not allow FrontendNetwork; keep direct script
        # behavior bounded by the same duration for its separate guard path.
        Start-Sleep -Seconds $DurationSeconds
    }
} finally {
    try {
        if (Test-Path -LiteralPath $statePath) {
            Write-LightrcaMilestone 'recovery_started' @{ deployment = $state.name }
        }
        $recoveryScript = Join-Path $PSScriptRoot 'Recover-OnlineBoutiqueFailure.ps1'
        if ($RunId -and $MilestonePath) {
            & $recoveryScript -LocalOrchestratorRunId $RunId -MilestonePath $MilestonePath
        } else {
            & $recoveryScript
        }
    } finally {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}
