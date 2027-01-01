#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Config,
    [string]$TspPath = (Join-Path $PSScriptRoot '..\build\Release\tsp.exe'),
    [string]$TunPath = (Join-Path $PSScriptRoot '..\third_party\windows-tun\tun2socks.exe'),
    [string]$DnsServer = '1.1.1.1',
    [switch]$Check
)

$ErrorActionPreference = 'Stop'

function Read-IPv4([string]$Value, [string]$Name) {
    $address = $null
    if (-not [ipaddress]::TryParse($Value, [ref]$address) -or $address.AddressFamily -ne 'InterNetwork' -or
        $address.ToString() -ne $Value -or $address.GetAddressBytes()[0] -eq 0 -or
        $address.GetAddressBytes()[0] -ge 224 -or [ipaddress]::IsLoopback($address)) {
        throw "$Name must be a non-loopback IPv4 address in dotted decimal notation."
    }
    return $address.ToString()
}

function Read-Port($Value, [int]$Default, [string]$Name) {
    if ($null -eq $Value) { return $Default }
    $port = 0
    if ([string]$Value -notmatch '^[0-9]+$' -or -not [int]::TryParse([string]$Value, [ref]$port) -or
        $port -lt 1 -or $port -gt 65535) {
        throw "$Name must be a port between 1 and 65535."
    }
    return $port
}

function Find-BestRoute([string]$Address) {
    $route = Find-NetRoute -RemoteIPAddress $Address -ErrorAction Stop |
        Where-Object DestinationPrefix | Select-Object -First 1
    if (-not $route) { throw "No IPv4 route to $Address." }
    return $route
}

function Update-RouteLease($Route, [timespan]$Lifetime) {
    $current = Get-NetRoute -InterfaceIndex $Route.InterfaceIndex -DestinationPrefix $Route.DestinationPrefix `
        -NextHop $Route.NextHop -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if (-not $current) { throw "The session route $($Route.DestinationPrefix) disappeared." }
    $current | Set-NetRoute -ValidLifetime $Lifetime -PreferredLifetime $Lifetime -ErrorAction Stop
}

function Invoke-TunCleanup([string]$Resource, [scriptblock]$Action) {
    try {
        & $Action
    } catch {
        Write-Warning "Could not clean up ${Resource}: $($_.Exception.Message)" -WarningAction Continue
    }
}

function Wait-ForChild([Diagnostics.Process]$Child, [string]$Name, [scriptblock]$Ready) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($Child.HasExited) { throw "$Name exited during startup (code $($Child.ExitCode))." }
        $result = & $Ready
        if ($result) { return $result }
        Start-Sleep -Milliseconds 200
    } while ($deadline.Elapsed.TotalSeconds -lt 15)
    throw "Timed out waiting for $Name to start."
}

$configFile = (Resolve-Path -LiteralPath $Config).ProviderPath
$tspExe = (Resolve-Path -LiteralPath $TspPath).ProviderPath
$tunExe = (Resolve-Path -LiteralPath $TunPath).ProviderPath
$tunDirectory = Split-Path -Parent $tunExe
if (-not (Test-Path -LiteralPath (Join-Path $tunDirectory 'wintun.dll') -PathType Leaf)) {
    throw 'wintun.dll must be next to tun2socks.exe. Run Install-TunDependencies.ps1 first.'
}
$settings = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
if ($settings -isnot [pscustomobject] -or ($null -ne $settings.mode -and $settings.mode -cne 'client')) {
    throw 'Use a TSP client JSON configuration.'
}
$serverIp = Read-IPv4 $settings.remote_ip 'remote_ip'
$serverPort = Read-Port $settings.remote_port 4433 'remote_port'
$socksPort = Read-Port $settings.listen_port 1080 'listen_port'
$DnsServer = Read-IPv4 $DnsServer 'DnsServer'
$adapterName = "TopSecret-$PID"
$adapterIp = '198.18.0.1'
$mtu = 1500
if ($serverIp -eq $adapterIp -or $DnsServer -eq $adapterIp -or $serverIp -eq $DnsServer) {
    throw 'The server, DNS resolver and TUN interface must have distinct addresses.'
}

# Pass the key only through the config file. Windows paths cannot contain a quote.
$tspArgs = '-c "{0}" -m client -l 127.0.0.1:{1} -r {2}:{3} --routing-mode tunnel-all' -f `
    $configFile, $socksPort, $serverIp, $serverPort
$tunArgs = '-device tun://{0} -proxy socks5://127.0.0.1:{1} -mtu {2} -loglevel warn' -f `
    $adapterName, $socksPort, $mtu

if ($Check) {
    & $tspExe --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "tsp --help failed (exit $LASTEXITCODE)." }
    & $tunExe -version
    if ($LASTEXITCODE -ne 0) { throw "tun2socks -version failed (exit $LASTEXITCODE)." }
    Write-Host "IPv4 TUN preflight: server ${serverIp}:$serverPort, SOCKS5 127.0.0.1:$socksPort, DNS $DnsServer."
    Write-Host 'Preflight only: no adapter, routes or DNS settings were changed.'
    return
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run Start-TspTun.ps1 from an elevated PowerShell. Use -Check without elevation.'
}

# Children enter the kill-on-close job atomically, even if the launcher is killed before finally.
if (-not ('Tsp.Windows.ChildJob' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Tsp.Windows {
    public sealed class ChildJob : IDisposable {
        private const int ProcThreadAttributeJobList = 0x0002000D;
        private const uint ExtendedStartupInfoPresent = 0x00080000;

        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int info, ref JobLimits limits, uint length);
        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfo {
            public uint cb;
            public IntPtr reserved, desktop, title;
            public uint x, y, xSize, ySize, xChars, yChars, fill, flags;
            public ushort show, reservedSize;
            public IntPtr reservedBytes, stdin, stdout, stderr;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx {
            public StartupInfo startup;
            public IntPtr attributes;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInfo {
            public IntPtr process, thread;
            public uint processId, threadId;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
            IntPtr value, IntPtr size, IntPtr previous, IntPtr returnedSize);
        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern bool CreateProcessW(string application, StringBuilder commandLine, IntPtr processAttributes,
            IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string directory,
            ref StartupInfoEx startup, out ProcessInfo process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        private readonly SafeFileHandle job;

        public ChildJob() {
            job = CreateJobObject(IntPtr.Zero, null);
            var limits = new JobLimits { LimitFlags = 0x2000 }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if (job.IsInvalid || !SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(JobLimits)))) {
                var error = new Win32Exception();
                job.Dispose();
                throw error;
            }
        }

        // JOB_LIST assigns the job as part of process creation (Windows 10+).
        // Never fall back to starting an uncontained process.
        public Process Start(string executable, string arguments, string directory) {
            if (String.IsNullOrEmpty(executable) || executable.IndexOf('"') >= 0 || executable.IndexOf('\0') >= 0 ||
                arguments == null || arguments.IndexOf('\0') >= 0 || String.IsNullOrEmpty(directory) || directory.IndexOf('\0') >= 0)
                throw new ArgumentException("Invalid process path or arguments.");
            bool held = false, initialized = false;
            IntPtr list = IntPtr.Zero, value = IntPtr.Zero;
            ProcessInfo pi = new ProcessInfo();
            try {
                job.DangerousAddRef(ref held);
                IntPtr size = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                if (size == IntPtr.Zero) throw new Win32Exception();
                list = Marshal.AllocHGlobal(size);
                if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) throw new Win32Exception();
                initialized = true;
                value = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(value, job.DangerousGetHandle());
                if (!UpdateProcThreadAttribute(list, 0, new IntPtr(ProcThreadAttributeJobList), value, new IntPtr(IntPtr.Size),
                    IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception();
                StartupInfoEx si = new StartupInfoEx();
                si.startup.cb = (uint)Marshal.SizeOf(typeof(StartupInfoEx));
                si.attributes = list;
                StringBuilder command = new StringBuilder("\"" + executable + "\" " + arguments);
                if (!CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, false, ExtendedStartupInfoPresent,
                    IntPtr.Zero, directory, ref si, out pi)) throw new Win32Exception();
                try {
                    Process child = Process.GetProcessById((int)pi.processId);
                    // Open the managed handle while the native process handle is still held.
                    IntPtr handle = child.Handle;
                    return child;
                } catch {
                    TerminateProcess(pi.process, 1);
                    throw;
                }
            } finally {
                if (pi.thread != IntPtr.Zero) CloseHandle(pi.thread);
                if (pi.process != IntPtr.Zero) CloseHandle(pi.process);
                if (initialized) DeleteProcThreadAttributeList(list);
                if (value != IntPtr.Zero) Marshal.FreeHGlobal(value);
                if (list != IntPtr.Zero) Marshal.FreeHGlobal(list);
                if (held) job.DangerousRelease();
            }
        }

        public void Dispose() { job.Dispose(); }
    }
}
'@
}

$hostPrefix = "$serverIp/32"
$hostRoute = $null
$routes = @()
$index = $null
$dnsTouched = $false
$tunAddress = $null
$tsp = $null
$tun = $null
$job = $null
$sessionLock = New-Object Threading.Mutex($false, 'Global\TopSecretTspTun')
$lockTaken = $false
$lease = New-TimeSpan -Seconds 45
$timer = [Diagnostics.Stopwatch]::StartNew()

try {
    try {
        $lockTaken = $sessionLock.WaitOne(0)
    } catch [Threading.AbandonedMutexException] {
        $lockTaken = $true
    }
    if (-not $lockTaken) { throw 'A TopSecret TUN session is already running.' }
    if (Get-NetAdapter -Name $adapterName -IncludeHidden -ErrorAction SilentlyContinue) {
        throw "Interface $adapterName already exists. Choose a new PowerShell process."
    }
    if (Get-NetTCPConnection -LocalPort $socksPort -State Listen -ErrorAction SilentlyContinue) {
        throw "TCP port $socksPort is already in use."
    }
    if (Get-NetRoute -InterfaceAlias 'TopSecret-*' -DestinationPrefix '0.0.0.0/1','128.0.0.0/1' `
            -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
        throw 'A previous TopSecret TUN session still has active routes. Wait for them to expire before restarting.'
    }
    if (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $adapterIp -ErrorAction SilentlyContinue) {
        throw "TUN address $adapterIp is already in use."
    }

    $job = New-Object Tsp.Windows.ChildJob
    $uplink = Find-BestRoute $serverIp
    if ($uplink.InterfaceAlias -like 'TopSecret-*') { throw 'A TSP TUN route is already selected for the server.' }
    if ($uplink.DestinationPrefix -ne $hostPrefix) {
        $hostRoute = New-NetRoute -DestinationPrefix $hostPrefix -InterfaceIndex $uplink.InterfaceIndex `
            -NextHop $uplink.NextHop -PolicyStore ActiveStore -ValidLifetime $lease -PreferredLifetime $lease `
            -ErrorAction Stop
    }

    $tsp = $job.Start($tspExe, $tspArgs, (Split-Path -Parent $configFile))
    $null = Wait-ForChild $tsp 'TSP SOCKS5 listener' {
        Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $socksPort -State Listen `
            -OwningProcess $tsp.Id -ErrorAction SilentlyContinue
    }

    $tun = $job.Start($tunExe, $tunArgs, $tunDirectory)
    $adapter = Wait-ForChild $tun 'Wintun interface' {
        Get-NetIPInterface -InterfaceAlias $adapterName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    }
    $index = $adapter.InterfaceIndex
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore `
        -NlMtuBytes $mtu -AutomaticMetric Disabled -InterfaceMetric 5 -ErrorAction Stop
    $tunAddress = New-NetIPAddress -InterfaceIndex $index -IPAddress $adapterIp -PrefixLength 32 `
        -PolicyStore ActiveStore -ErrorAction Stop
    $null = Wait-ForChild $tun 'TUN IPv4 address' {
        Get-NetIPAddress -InterfaceIndex $index -IPAddress $adapterIp -AddressState Preferred -ErrorAction SilentlyContinue
    }
    $dnsTouched = $true
    Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $DnsServer -ErrorAction Stop

    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1') {
        $routes += New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $index -NextHop 0.0.0.0 `
            -RouteMetric 1 -PolicyStore ActiveStore -ValidLifetime $lease -PreferredLifetime $lease -ErrorAction Stop
    }
    $serverRoute = Find-BestRoute $serverIp
    if ($serverRoute.InterfaceIndex -ne $uplink.InterfaceIndex -or $serverRoute.NextHop -ne $uplink.NextHop -or
        (Find-BestRoute $DnsServer).InterfaceIndex -ne $index) {
        throw 'An existing network route conflicts with the TUN or the TSP server route.'
    }

    Write-Host "IPv4 TUN started ($adapterName). IPv6 remains outside TUN. Press Ctrl+C to stop."
    while (-not $tsp.HasExited -and -not $tun.HasExited) {
        if ($timer.Elapsed.TotalSeconds -ge 8) {
            $originalRoute = Get-NetRoute -InterfaceIndex $uplink.InterfaceIndex -PolicyStore ActiveStore `
                -DestinationPrefix $uplink.DestinationPrefix -NextHop $uplink.NextHop -ErrorAction SilentlyContinue
            $uplinkInterface = Get-NetIPInterface -InterfaceIndex $uplink.InterfaceIndex -AddressFamily IPv4 `
                -ConnectionState Connected -ErrorAction SilentlyContinue
            $currentRoute = Find-BestRoute $serverIp
            if (-not $originalRoute -or -not $uplinkInterface -or $currentRoute.InterfaceIndex -ne $uplink.InterfaceIndex -or
                $currentRoute.NextHop -ne $uplink.NextHop) {
                throw 'The route to the TSP server changed. Restart TUN after the network reconnects.'
            }
            if ((Find-BestRoute $DnsServer).InterfaceIndex -ne $index) {
                throw 'The route to the configured DNS server no longer uses the TUN interface.'
            }
            if ($hostRoute) {
                Update-RouteLease $hostRoute $lease
            }
            foreach ($route in $routes) {
                Update-RouteLease $route $lease
            }
            $timer.Restart()
        }
        Start-Sleep -Milliseconds 250
    }
    $child = if ($tsp.HasExited) { $tsp } else { $tun }
    throw "$($child.ProcessName) stopped (exit code $($child.ExitCode))."
} finally {
    try {
        foreach ($route in $routes) {
            Invoke-TunCleanup "TUN route $($route.DestinationPrefix)" {
                $route | Remove-NetRoute -Confirm:$false -ErrorAction Stop
            }
        }
        if ($dnsTouched) {
            Invoke-TunCleanup "DNS on $adapterName" {
                $liveAdapter = Get-NetIPInterface -InterfaceIndex $index -InterfaceAlias $adapterName `
                    -AddressFamily IPv4 -ErrorAction SilentlyContinue
                if ($liveAdapter) {
                    Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses -ErrorAction Stop
                }
            }
        }
        if ($tunAddress) {
            Invoke-TunCleanup "address $adapterIp on $adapterName" {
                $tunAddress | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop
            }
        }
        if ($hostRoute) {
            Invoke-TunCleanup "server route $hostPrefix" {
                $hostRoute | Remove-NetRoute -Confirm:$false -ErrorAction Stop
            }
        }
    } finally {
        try {
            if ($job) { Invoke-TunCleanup 'child process job' { $job.Dispose() } }
            foreach ($child in @($tun, $tsp)) {
                if ($child) {
                    Invoke-TunCleanup "child process $($child.Id)" {
                        if (-not $child.HasExited -and -not $child.WaitForExit(1000)) {
                            Stop-Process -InputObject $child -ErrorAction Stop
                        }
                    }
                }
            }
        } finally {
            if ($lockTaken) { $sessionLock.ReleaseMutex() }
            $sessionLock.Dispose()
        }
    }
}
