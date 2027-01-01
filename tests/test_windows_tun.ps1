#Requires -Version 5.1
param()
$ErrorActionPreference = 'Stop'

# Run the launcher logic with only its elevation/job/mutex setup replaced.
# All network and process commands below are local functions; no real process is started.
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\windows\Start-TspTun.ps1') -Raw
$begin = $source.IndexOf('$identity = [Security.Principal.WindowsIdentity]')
$end = $source.IndexOf('$hostPrefix = "$serverIp/32"')
if ($begin -lt 0 -or $end -le $begin) { throw 'Launcher setup markers changed.' }
$source = $source.Remove($begin, $end - $begin)
$source = $source.Replace("New-Object Threading.Mutex(`$false, 'Global\TopSecretTspTun')", '(New-FakeLock)')
$source = $source.Replace('New-Object Tsp.Windows.ChildJob', '(New-FakeJob)')
$source = $source.Replace('[Diagnostics.Stopwatch]::StartNew()', '(New-FakeTimer)')
$source = $source.Replace('[Diagnostics.Process]$Child', '$Child')
foreach ($required in '(New-FakeLock)', '(New-FakeJob)', '(New-FakeTimer)') {
    if (-not $source.Contains($required)) { throw "Missing test substitution: $required" }
}
$launch = [scriptblock]::Create($source)

function Assert-That($condition, [string]$message) {
    if (-not $condition) { throw "Assertion failed: $message" }
}
function New-FakeLock {
    $o = [pscustomobject]@{}
    $o | Add-Member ScriptMethod WaitOne { param($n) $true }
    $o | Add-Member ScriptMethod ReleaseMutex { $script:s.released = $true }
    $o | Add-Member ScriptMethod Dispose { $script:s.lockDisposed = $true }
    $o
}
function New-FakeJob {
    $o = [pscustomobject]@{}
    $o | Add-Member ScriptMethod Start {
        param($file, $arguments, $directory)
        $script:s.added++
        Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory $directory -NoNewWindow -PassThru
    }
    $o | Add-Member ScriptMethod Dispose { $script:s.jobDisposed = $true }
    $o
}
function New-FakeTimer {
    $o = [pscustomobject]@{ Elapsed = [pscustomobject]@{ TotalSeconds = 9 } }
    $o | Add-Member ScriptMethod Restart { $this.Elapsed.TotalSeconds = 0 }
    $o
}
function Resolve-Path { param($LiteralPath) [pscustomobject]@{ ProviderPath = (Join-Path 'C:\fake' $LiteralPath) } }
function Test-Path { param($LiteralPath, $PathType) $true }
function Get-Content { param($LiteralPath, [switch]$Raw) '{"mode":"client","remote_ip":"203.0.113.10","remote_port":4433,"listen_port":1080}' }
function Get-NetAdapter { }
function Get-NetTCPConnection { param($LocalAddress, $LocalPort, $State, $OwningProcess) if ($OwningProcess) { [pscustomobject]@{ Id = $OwningProcess } } }
function Get-NetRoute {
    [CmdletBinding()]
    param($InterfaceAlias, $DestinationPrefix, $PolicyStore, $InterfaceIndex, $NextHop)
    if (-not $InterfaceIndex) { return }
    if ($InterfaceIndex -eq 7) {
        if ($script:s.scenario -ne 'loss') { [pscustomobject]@{ InterfaceIndex = 7; DestinationPrefix = $DestinationPrefix; NextHop = $NextHop } }
        return
    }
    if ($script:s.scenario -eq 'routeLoss' -and $DestinationPrefix -eq '128.0.0.0/1') { return }
    if ($script:s.created -contains $DestinationPrefix) {
        [pscustomobject]@{ InterfaceIndex = $InterfaceIndex; DestinationPrefix = $DestinationPrefix; NextHop = $NextHop }
    }
}
function Find-NetRoute {
    [CmdletBinding()]
    param($RemoteIPAddress)
    if ($RemoteIPAddress -eq '1.1.1.1') {
        $script:s.dnsLookups++
        $index = if ($script:s.scenario -eq 'dnsLoss' -and $script:s.dnsLookups -gt 1) { 7 } else { 42 }
        [pscustomobject]@{ DestinationPrefix = '0.0.0.0/1'; InterfaceIndex = $index; NextHop = '0.0.0.0' }
    } else {
        [pscustomobject]@{ DestinationPrefix = '0.0.0.0/0'; InterfaceIndex = 7; InterfaceAlias = 'Ethernet'; NextHop = '192.0.2.1' }
    }
}
function Get-NetIPAddress {
    param($AddressFamily, $IPAddress, $InterfaceIndex, $AddressState)
    if ($InterfaceIndex) { [pscustomobject]@{ IPAddress = $IPAddress } }
}
function Get-NetIPInterface {
    [CmdletBinding()] param($InterfaceAlias, $AddressFamily, $InterfaceIndex, $ConnectionState)
    if ($InterfaceAlias -and $InterfaceIndex) {
        $script:s.dnsGuardChecked++
        if ($script:s.scenario -eq 'adapterGone') { return }
    }
    $idx = if ($InterfaceIndex) { $InterfaceIndex } else { 42 }
    [pscustomobject]@{ InterfaceIndex = $idx }
}
function Set-NetIPInterface { [CmdletBinding()] param($InterfaceIndex, $AddressFamily, $PolicyStore, $NlMtuBytes, $AutomaticMetric, $InterfaceMetric) $script:s.mtu = $NlMtuBytes }
function New-NetIPAddress { [CmdletBinding()] param($InterfaceIndex, $IPAddress, $PrefixLength, $PolicyStore) [pscustomobject]@{ IPAddress = $IPAddress } }
function Set-DnsClientServerAddress {
    [CmdletBinding()]
    param($InterfaceIndex, $ServerAddresses, [switch]$ResetServerAddresses)
    if ($ResetServerAddresses) { $script:s.dnsReset++ } else { $script:s.dnsSet++ }
}
function New-NetRoute {
    [CmdletBinding()]
    param($DestinationPrefix, $InterfaceIndex, $NextHop, $PolicyStore, $ValidLifetime, $PreferredLifetime, $RouteMetric)
    if ($script:s.scenario -eq 'failure' -and $DestinationPrefix -eq '128.0.0.0/1') { throw 'injected route failure' }
    $script:s.created += $DestinationPrefix
    [pscustomobject]@{ DestinationPrefix = $DestinationPrefix; InterfaceIndex = $InterfaceIndex; NextHop = $NextHop }
}
function Remove-NetRoute {
    [CmdletBinding(SupportsShouldProcess=$true)] param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        $script:s.removeAttempts += $InputObject.DestinationPrefix
        if ($script:s.scenario -eq 'cleanupFailure' -and $InputObject.DestinationPrefix -eq '0.0.0.0/1') { throw 'injected cleanup failure' }
        $script:s.removed += $InputObject.DestinationPrefix
    }
}
function Remove-NetIPAddress {
    [CmdletBinding(SupportsShouldProcess=$true)] param([Parameter(ValueFromPipeline)]$InputObject)
    process { $script:s.addressRemoved++ }
}
function Set-NetRoute {
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $ValidLifetime, $PreferredLifetime)
    process {
        $script:s.renewed++
        $script:s.renewedPrefixes += $InputObject.DestinationPrefix
    }
}
function Start-Process {
    param($FilePath, $ArgumentList, $WorkingDirectory, [switch]$NoNewWindow, [switch]$PassThru)
    $script:s.arguments += $ArgumentList
    if (($script:s.scenario -eq 'startFirstFailure' -and $script:s.children.Count -eq 0) -or
        ($script:s.scenario -eq 'startSecondFailure' -and $script:s.children.Count -eq 1)) {
        throw 'injected child creation failure'
    }
    $o = [pscustomobject]@{ Id = (100 + $script:s.children.Count); HasExited = $false; ExitCode = 23; ProcessName = 'fake' }
    $o | Add-Member ScriptMethod WaitForExit { param($ms) $false }
    $script:s.children += $o
    $o
}

function Stop-Process { param($InputObject) $InputObject.HasExited = $true; $script:s.stopped++ }
function Start-Sleep {
    param($Milliseconds)
    if ($script:s.scenario -in 'exit','cleanupFailure','adapterGone') { $script:s.children[1].HasExited = $true }
    else { throw 'Unexpected wait in fake launcher' }
}

foreach ($scenario in 'exit', 'failure', 'loss', 'routeLoss', 'dnsLoss', 'cleanupFailure', 'adapterGone') {
    $script:s = @{ scenario = $scenario; created = @(); removed = @(); arguments = @(); children = @();
        released = $false; lockDisposed = $false; jobDisposed = $false; added = 0; stopped = 0;
        dnsSet = 0; dnsReset = 0; dnsLookups = 0; dnsGuardChecked = 0; addressRemoved = 0; renewed = 0;
        renewedPrefixes = @(); mtu = 0; removeAttempts = @() }
    $message = ''
    try { & $launch -Config 'config.json' -TspPath 'tsp.exe' -TunPath 'tun2socks.exe' }
    catch { $message = $_.Exception.Message }
    switch ($scenario) {
        'exit' { Assert-That ($message -match 'stopped \(exit code 23\)') "child exit reported: $message" }
        'failure' { Assert-That ($message -eq 'injected route failure') "route failure propagated: $message" }
        'loss' { Assert-That ($message -match 'route to the TSP server changed') "route loss reported: $message" }
        'routeLoss' { Assert-That ($message -match 'session route 128.0.0.0/1 disappeared') "owned route loss reported: $message" }
        'dnsLoss' { Assert-That ($message -match 'DNS server no longer uses') "DNS route loss reported: $message" }
        'cleanupFailure' { Assert-That ($message -match 'stopped \(exit code 23\)') "cleanup preserved child error: $message" }
        'adapterGone' { Assert-That ($message -match 'stopped \(exit code 23\)') "adapter disappearance: $message" }
    }
    Assert-That ($script:s.added -eq 2 -and $script:s.jobDisposed -and $script:s.released -and $script:s.lockDisposed) 'job and lock cleanup'
    $expectedReset = if ($scenario -eq 'adapterGone') { 0 } else { 1 }
    Assert-That ($script:s.dnsSet -eq 1 -and $script:s.dnsReset -eq $expectedReset -and $script:s.addressRemoved -eq 1) 'DNS and address rollback'
    Assert-That ($script:s.dnsGuardChecked -eq 1) 'DNS reset checked against session interface'
    Assert-That ((($script:s.created | Sort-Object) -join ',') -eq (($script:s.removeAttempts | Sort-Object) -join ',')) 'all created routes have cleanup attempted'
    $expectedRemoved = $script:s.created.Count
    if ($scenario -eq 'cleanupFailure') { $expectedRemoved-- }
    Assert-That ($script:s.removed.Count -eq $expectedRemoved) 'remaining routes cleaned despite errors'
    Assert-That ($script:s.mtu -eq 1500 -and $script:s.stopped -ge 1) 'MTU configured and remaining children stopped'
    Assert-That ($script:s.arguments[0] -match '127\.0\.0\.1:1080' -and $script:s.arguments[1] -match 'socks5://127\.0\.0\.1:1080') 'local SOCKS endpoints'
    if ($scenario -eq 'failure') { Assert-That ($script:s.created.Count -eq 2) 'partial route setup exercised' }
    else { Assert-That ($script:s.created.Count -eq 3) 'both tunnel routes installed' }
    if ($scenario -eq 'exit') {
        Assert-That ($script:s.renewed -eq 3) 'route leases renewed before child exit'
        Assert-That ((($script:s.renewedPrefixes | Sort-Object) -join ',') -eq (($script:s.created | Sort-Object) -join ',')) 'only owned routes renewed'
    }
    Write-Output "PASS $scenario"
}

foreach ($scenario in 'startFirstFailure', 'startSecondFailure') {
    $script:s = @{ scenario = $scenario; created = @(); removed = @(); arguments = @(); children = @();
        released = $false; lockDisposed = $false; jobDisposed = $false; added = 0; stopped = 0;
        dnsSet = 0; dnsReset = 0; dnsLookups = 0; dnsGuardChecked = 0; addressRemoved = 0; renewed = 0;
        renewedPrefixes = @(); mtu = 0; removeAttempts = @() }
    $message = ''
    try { & $launch -Config 'config.json' -TspPath 'tsp.exe' -TunPath 'tun2socks.exe' }
    catch { $message = $_.Exception.Message }
    Assert-That ($message -match 'injected child creation failure') "creation error propagated: $message"
    Assert-That ($script:s.jobDisposed -and $script:s.released -and $script:s.lockDisposed) 'creation failure releases job and lock'
    Assert-That ($script:s.created.Count -eq $script:s.removeAttempts.Count) 'creation failure rolls back owned routes'
    $expectedChildren = if ($scenario -eq 'startFirstFailure') { 0 } else { 1 }
    Assert-That ($script:s.children.Count -eq $expectedChildren -and $script:s.stopped -eq $expectedChildren) 'previous child cleaned up'
    Write-Output "PASS $scenario"
}
