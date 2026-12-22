# Runs only on disposable GitHub-hosted runners. Always restores their network.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows') {
    throw 'Use a disposable GitHub-hosted Windows runner for this network test'
}
Set-Location (Join-Path $PSScriptRoot '..')
$vpnVersion = python scripts/package_version.py
if ($LASTEXITCODE -ne 0) { throw 'Invalid installer version' }
$msi = (Resolve-Path "build/Сеть-$vpnVersion-windows-x64.msi").Path
function Get-SetState {
    $output = python scripts/desktop_control_fixture.py state
    if ($LASTEXITCODE -ne 0) { throw 'Local service unavailable' }
    return ($output | ConvertFrom-Json)
}
$agent = Join-Path $env:ProgramFiles 'LineVPN/resources/agent/set-agent.exe'
$log = Join-Path (Get-Location) 'build/windows-install.log'
$nativeOK = $false
$env:LINEVPN_NATIVE_RECOVERY_TEST = "1"
# Compile before applying WFP. After killing the agent the runner has no egress.
$wfpTest = Join-Path $env:RUNNER_TEMP 'linevpn-wfp.test.exe'
go test -c -o $wfpTest ./internal/platform
if ($LASTEXITCODE -ne 0) { throw 'WFP tests failed to compile' }
function Assert-WfpState([string]$Phase) {
    if ($Phase -eq 'active') {
        & $agent -check-service
        if ($LASTEXITCODE -ne 0) { throw 'Agent did not become ready' }
        $tun = @(Get-NetIPAddress -IPAddress '172.29.255.1' -AddressFamily IPv4)
        if ($tun.Count -ne 1) { throw 'Expected one active TUN' }
        $env:LINEVPN_WFP_TUN_INDEX = $tun[0].InterfaceIndex
    }
    $env:LINEVPN_WFP_EXPECT = $Phase
    & $wfpTest '-test.run=^TestNativeWFPState$' '-test.v'
    if ($LASTEXITCODE -ne 0) { throw "Unexpected WFP state ($Phase)" }
}
Assert-WfpState removed
& $wfpTest '-test.run=^(TestLegacyUninstallCleanup|TestWFP.*)$' '-test.v'
if ($LASTEXITCODE -ne 0) { throw "Legacy WFP migration failed" }
try {
    $install = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"')) -PassThru
    # Observe the disposable service before a failed MSI rolls it back.
    # Do not publish the operator status, certificate, tokens or local paths.
    if (-not $install.WaitForExit(15000)) {
        $service = Get-Service LineVPN -ErrorAction SilentlyContinue
        Write-Output "MSI startup service state: $($service.Status)"
        @'
import os, pathlib, sys
sys.path.insert(0, 'scripts')
from desktop_control_fixture import owner_state
try:
    state = owner_state(pathlib.Path(os.environ['PROGRAMDATA']) / 'LineVPN')
    problem = state.get('power_error') or ''
    prefixes = {'системная защита': 'bootstrap', 'TUN': 'tun', 'фильтр TUN': 'filter', 'DNS': 'dns'}
    stage = prefixes.get(problem.partition(':')[0], 'other' if problem else 'none')
    print('MSI network failure stage:', stage)
except Exception as error:
    print('MSI private status unavailable:', type(error).__name__)
'@ | python -
        $install.WaitForExit()
    }
    if ($install.ExitCode -notin @(0, 3010)) { throw "MSI installation failed: $($install.ExitCode)" }
    Write-Output 'MSI installed; waiting for local service'
    Assert-WfpState active
    $state = Get-SetState
    if (-not $state.vpn_enabled -or -not $state.tunnel -or -not $state.guard) { throw 'TUN or persistent guard unavailable' }
    $service = Get-CimInstance Win32_Service -Filter "Name='LineVPN'"
    $image = (Get-Process -Id $service.ProcessId).Path
    if ($image -ne (Resolve-Path -LiteralPath $agent).Path) { throw 'Wrong agent running under LineVPN' }
    $legacyAgent = Join-Path (Split-Path -Parent $agent) 'linevpn-agent.exe'
    if (Test-Path -LiteralPath $legacyAgent) { throw 'Legacy agent installed beside set-agent' }
    # The installer delegates SCM control to this SID, never service
    # configuration, ownership changes or unrestricted process access.
    $operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $sddl = (sc.exe sdshow LineVPN | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect service permissions' }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $grants = @($descriptor.DiscretionaryAcl | Where-Object {
        $_.AceType -eq 'AccessAllowed' -and $_.SecurityIdentifier -eq $operatorSid
    })
    if ($grants.Count -ne 1 -or $grants[0].AccessMask -ne 0x34) { throw 'Unexpected installer SID service rights' }
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        if ($entry.AceType -eq 'AccessAllowed' -and $entry.SecurityIdentifier.Value -in @('S-1-1-0','S-1-5-4','S-1-5-11','S-1-5-32-545') -and ($entry.AccessMask -band 0x30)) {
            throw 'Service start/stop exposed to other users'
        }
    }
    # Verify the installed DACL, including explicit grants left by other users.
    $ownerSID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $dataDir = Join-Path $env:ProgramData 'LineVPN'
    foreach ($file in @('desktop-operator.json', 'control/session.json', 'control/settings.key')) {
        $acl = Get-Acl -LiteralPath (Join-Path $dataDir $file)
        if (-not $acl.AreAccessRulesProtected) { throw 'Private session inherits access' }
        $readers = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') })
        if ($file -eq 'desktop-operator.json') {
            if ($readers.Count -ne 1 -or $readers[0].IdentityReference.Value -ne $ownerSID -or
                $readers[0].AccessControlType -ne 'Allow' -or
                ($readers[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData)) {
                throw 'Expected read-only access for the installing account'
            }
        } elseif ($readers.Count) { throw 'Private control material readable by another account' }
    }
    # Exercise the shipped Electron/ASAR against the actual service, too.
    $env:LINEVPN_SMOKE_TEST_REPORT = Join-Path (Get-Location) 'build/windows-gui.txt'
    $shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Сеть.lnk'
    Copy-Item -LiteralPath $shortcut -Destination build/windows-shortcut.lnk -Force
    $gui = Start-Process $shortcut -ArgumentList '--background' -PassThru
    if (-not $gui.WaitForExit(45000)) { $gui.Kill(); throw 'Packaged Сеть UI did not become ready' }
    if ($gui.ExitCode -ne 0 -or -not (Test-Path $env:LINEVPN_SMOKE_TEST_REPORT)) { throw 'Packaged Сеть UI cannot communicate with its service' }
    Remove-Item Env:LINEVPN_SMOKE_TEST_REPORT
    Write-Output 'Service ready; checking DNS and direct traffic'
    $answer = Resolve-DnsName example.com -Server 172.29.255.2 -Type A -DnsOnly -QuickTimeout
    if (-not ($answer.IPAddress -match '^198\.(18|19)\.')) { throw 'TUN DNS did not return a fake IP' }
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -ne 0) { throw 'Unapproved direct connection failed' }
    $state = Get-SetState
    if (@($state.requests | Where-Object { $_.target -eq '1.1.1.1' }).Count -ne 0) { throw 'Healthy direct traffic produced a proposal' }
    $curlApp = @($state.applications | Where-Object { $_.name -eq 'curl.exe' })[0]
    if (-not $curlApp.id) { throw 'Native connection owner was not identified' }
    $decision = @{id=$curlApp.id;decision='trusted'} | ConvertTo-Json
    $decision | python scripts/desktop_control_fixture.py applications | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not approve application through private control' }
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 2 --max-time 3 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -eq 0) { throw 'Offline trusted app bypassed VPN' }
    $decision = @{id=$curlApp.id;decision='addresses'} | ConvertTo-Json
    $decision | python scripts/desktop_control_fixture.py applications | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore address policy through private control' }
    try { '{"target":"1.1.1.1","action":"approve","revision":0}' | python scripts/desktop_control_fixture.py rules | Out-Null } catch { }
    $state = Get-SetState
    if ($state.pending_protection -notcontains '1.1.1.1') { throw 'Approval not protected locally' }
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 2 --max-time 3 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -eq 0) { throw 'Offline approved address bypassed VPN' }
    python scripts/test-desktop-power.py
    if ($LASTEXITCODE -ne 0) { throw 'Native power cycle regression failed' }
    Write-Output 'Checking SCM stop/start with protection enabled'
    $worker = Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='LineVPN'").ProcessId
    Stop-Service -Name LineVPN
    if (-not $worker.WaitForExit(30000)) { throw 'Stopped service still has a worker' }
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 2 --max-time 3 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -eq 0) { throw 'Stopping the service released the guard' }
    Start-Service -Name LineVPN
    Assert-WfpState active
    Write-Output 'Checking abrupt process termination and retained protection'
    Set-Service LineVPN -StartupType Disabled
    $vpnProcess = (Get-CimInstance Win32_Service -Filter "Name='LineVPN'").ProcessId
    Stop-Process -Id $vpnProcess -Force
    (Get-Service LineVPN).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Assert-WfpState crashed
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -eq 0) { throw 'Protected traffic escaped after process termination' }
    Set-Service LineVPN -StartupType Automatic
    Start-Service LineVPN
    Assert-WfpState active
    $state = Get-SetState
    if (-not $state.vpn_enabled -or $state.pending_protection -notcontains '1.1.1.1') { throw 'Restart lost protected address or enabled intent' }
    python scripts/test-desktop-clean-install.py $msi
    if ($LASTEXITCODE -ne 0) { throw 'Clean install lifecycle failed' }
    # An enabled service must stop cleanly before MSI removes its executable.
    $remove = Start-Process msiexec.exe -ArgumentList @('/x', ('"' + $msi + '"'), '/qn', '/norestart') -Wait -PassThru
    if ($remove.ExitCode -notin @(0,3010)) { throw "MSI removal failed: $($remove.ExitCode)" }
    if (Get-Service LineVPN -ErrorAction SilentlyContinue) { throw 'Service survived uninstall' }
    if ((Test-Path $agent) -or (Test-Path $legacyAgent)) { throw 'Agent survived uninstall' }
    Assert-WfpState removed
    & curl.exe -q --noproxy '*' --silent --output NUL --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace
    if ($LASTEXITCODE -ne 0) { throw 'Network failed after uninstall' }
    Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout | Out-Null
    $nativeOK = $true
} finally {
    # MSI type-2 custom actions lose stderr; the helper records its failure in
    # the OS Application log. Collect only our source, never unrelated events.
    Get-WinEvent -LogName Application -MaxEvents 500 -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -eq 'LineVPN Installer' } |
        ForEach-Object { "$($_.TimeCreated): $($_.Properties.Value -join ' ')" } |
        Tee-Object -FilePath build/windows-installer-errors.txt
    if (Get-Service LineVPN -ErrorAction SilentlyContinue) {
        Set-Service LineVPN -StartupType Disabled
        Stop-Service LineVPN -ErrorAction Continue
    }
    & apps/desktop/assets/set-agent.exe -recover-network
    if (-not $nativeOK) { Start-Process msiexec.exe -ArgumentList @('/x', ('"' + $msi + '"'), '/qn', '/norestart') -Wait | Out-Null }
}
if ($nativeOK) { 'PASS: MSI uninstall/fresh install clears state and leaves one product, DNS, protected failures, off/on, IPv4/IPv6 WFP after crash/restart and uninstall recovery' | Set-Content build/windows-native.txt }
