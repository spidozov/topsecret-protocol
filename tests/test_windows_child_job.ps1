#Requires -Version 5.1
param()
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required.' }

# Load only the job implementation; never execute the elevated launcher.
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\windows\Start-TspTun.ps1') -Raw
$begin = $source.IndexOf("if (-not ('Tsp.Windows.ChildJob' -as [type]))")
$end = $source.IndexOf('$hostPrefix = "$serverIp/32"')
if ($begin -lt 0 -or $end -le $begin) { throw 'Job implementation markers changed.' }
& ([scriptblock]::Create($source.Substring($begin, $end - $begin)))

$job = New-Object Tsp.Windows.ChildJob
$child = $null
try {
    # A bounded local child avoids console-input and network dependencies.
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $child = $job.Start($exe, '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"', $env:SystemRoot)
    if ($child.HasExited) { throw 'Child exited before job disposal.' }
    $job.Dispose()
    if (-not $child.WaitForExit(10000)) { throw 'Job disposal did not terminate child.' }
    Write-Output 'PASS job disposal terminates real local child'
} finally {
    $job.Dispose()
    if ($child) {
        if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
        $child.Dispose()
    }
}

$job = New-Object Tsp.Windows.ChildJob
try {
    $failed = $false
    try { $unexpected = $job.Start((Join-Path $env:SystemRoot 'missing-child-job-test.exe'), '', $env:SystemRoot) }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 2) { throw }
        $failed = $true
    }
    if (-not $failed) {
        if ($unexpected) { $unexpected.Dispose() }
        throw 'Missing executable should fail.'
    }
    Write-Output 'PASS missing executable rejected'
} finally { $job.Dispose() }
