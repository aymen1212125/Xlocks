<#
.SYNOPSIS
  Point this Windows 11 PC at the Xlocks server (DNS + explicit proxy), or undo it.
.EXAMPLE
  .\xlocks-client.ps1 -Action on  -Server 192.168.1.10 -CaFile .\xlocks-ca.crt   (run as Administrator)
  .\xlocks-client.ps1 -Action off
  .\xlocks-client.ps1 -Action status
.NOTES
  If you started the server with `dns_port` other than 53, Windows cannot use it for DNS:
  use -NoDns and rely on the proxy only. Always run `-Action off` BEFORE shutting the server down.
#>
param(
    [Parameter(Mandatory)][ValidateSet('on', 'off', 'status')][string]$Action,
    [string]$Server,
    [int]$ProxyPort = 8080,
    [string]$Interface,
    [string]$CaFile,
    [switch]$NoDns
)
$ErrorActionPreference = 'Stop'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

function Update-ProxyState {
    # Tell running programs the proxy setting changed
    Add-Type -Namespace Xlocks -Name Native -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("wininet.dll")]
public static extern bool InternetSetOption(System.IntPtr h, int o, System.IntPtr b, int l);
'@
    [void][Xlocks.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
    [void][Xlocks.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}

function Get-Adapter {
    if ($Interface) { return $Interface }
    (Get-NetAdapter | Where-Object Status -eq 'Up' | Sort-Object LinkSpeed -Descending |
        Select-Object -First 1).Name
}

switch ($Action) {
    'on' {
        if (-not $Server) { throw 'Give the LAN address of the Xlocks PC with -Server' }
        if ($CaFile) {
            Import-Certificate -FilePath $CaFile -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
            Write-Host 'Certificate installed for this user (confirm the Windows prompt).'
        }
        Set-ItemProperty $key ProxyServer "${Server}:${ProxyPort}"
        Set-ItemProperty $key ProxyOverride '<local>'
        Set-ItemProperty $key ProxyEnable 1
        Update-ProxyState
        if (-not $NoDns) {
            $adapter = Get-Adapter
            Set-DnsClientServerAddress -InterfaceAlias $adapter -ServerAddresses $Server
            Clear-DnsClientCache
            Write-Host "DNS on '$adapter' set to $Server"
        }
        Write-Host "Proxy set to ${Server}:${ProxyPort}. Restart your browser."
    }
    'off' {
        Set-ItemProperty $key ProxyEnable 0
        Remove-ItemProperty $key ProxyServer -ErrorAction SilentlyContinue
        Update-ProxyState
        if (-not $NoDns) {
            Set-DnsClientServerAddress -InterfaceAlias (Get-Adapter) -ResetServerAddresses
            Clear-DnsClientCache
        }
        Write-Host 'Proxy and DNS restored to automatic.'
    }
    'status' {
        $p = Get-ItemProperty $key
        Write-Host "Proxy enabled: $($p.ProxyEnable)  server: $($p.ProxyServer)"
        Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses |
            Format-Table InterfaceAlias, ServerAddresses
    }
}
