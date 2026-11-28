<#
.SYNOPSIS
  Apunta el subdominio DuckDNS a la IP actual del ALB.
  (DuckDNS solo admite registros A; si AWS cambia la IP del ALB, vuelva a ejecutar este script.)
.EXAMPLE
  .\pruebas\actualizar_duckdns.ps1 -Subdominio medinet-far -AlbDns (terraform -chdir=infra output -raw alb_dns)
#>
param(
  [Parameter(Mandatory)][string]$Subdominio,
  [Parameter(Mandatory)][string]$AlbDns
)
$ErrorActionPreference = "Stop"
$archivoToken = Join-Path $env:USERPROFILE ".duckdns-token"   # fuera del repositorio
if (-not $env:DUCKDNS_TOKEN -and (Test-Path $archivoToken)) { $env:DUCKDNS_TOKEN = (Get-Content $archivoToken -Raw).Trim() }
if (-not $env:DUCKDNS_TOKEN) { throw "Defina `$env:DUCKDNS_TOKEN o guarde el token en $archivoToken" }
$ip = (Resolve-DnsName $AlbDns -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
$r = Invoke-RestMethod "https://www.duckdns.org/update?domains=$Subdominio&token=$($env:DUCKDNS_TOKEN)&ip=$ip" -UseBasicParsing
Write-Host "$Subdominio.duckdns.org -> $ip  (respuesta DuckDNS: $r)"
