<#
.SYNOPSIS
  Obtiene un certificado TLS válido de Let's Encrypt para el subdominio DuckDNS (validación DNS-01)
  y lo importa en AWS Certificate Manager (ACM) para usarlo en el ALB.
.EXAMPLE
  $env:DUCKDNS_TOKEN = '<token de duckdns.org>'   # solo en la sesión, nunca en archivos
  .\pruebas\obtener_certificado.ps1 -Dominio medinet-far.duckdns.org -Email tu_correo@ejemplo.com
#>
param(
  [Parameter(Mandatory)][string]$Dominio,
  [Parameter(Mandatory)][string]$Email,
  [string]$Region = "us-east-1"
)
$ErrorActionPreference = "Stop"
$archivoToken = Join-Path $env:USERPROFILE ".duckdns-token"   # fuera del repositorio
if (-not $env:DUCKDNS_TOKEN -and (Test-Path $archivoToken)) { $env:DUCKDNS_TOKEN = (Get-Content $archivoToken -Raw).Trim() }
if (-not $env:DUCKDNS_TOKEN) { throw "Defina `$env:DUCKDNS_TOKEN o guarde el token en $archivoToken" }
aws sts get-caller-identity --query Account --output text | Out-Null
if ($LASTEXITCODE -ne 0) { throw "No hay credenciales válidas de AWS Academy (revise ~/.aws/credentials)." }

$base = Join-Path $PSScriptRoot "..\herramientas\lego"
New-Item -ItemType Directory -Force $base | Out-Null
$exe = Join-Path $base "lego.exe"
if (-not (Test-Path $exe)) {
  $ver = "v4.21.0"
  $zip = Join-Path $base "lego.zip"
  Invoke-WebRequest "https://github.com/go-acme/lego/releases/download/$ver/lego_${ver}_windows_amd64.zip" -OutFile $zip -UseBasicParsing
  Expand-Archive $zip -DestinationPath $base -Force
}

$datos = Join-Path $base "datos"   # carpeta ignorada por git: contiene la llave privada
& $exe --accept-tos --email $Email --dns duckdns --dns.resolvers "1.1.1.1:53" --domains $Dominio `
  --key-type rsa2048 --path $datos run --no-bundle
if ($LASTEXITCODE -ne 0) { throw "lego no pudo emitir el certificado (revise el token y el subdominio)." }

$cert   = Join-Path $datos "certificates\$Dominio.crt"
$llave  = Join-Path $datos "certificates\$Dominio.key"
$cadena = Join-Path $datos "certificates\$Dominio.issuer.crt"
$arn = aws acm import-certificate --region $Region --certificate "fileb://$cert" `
  --private-key "fileb://$llave" --certificate-chain "fileb://$cadena" --query CertificateArn --output text
Write-Host "Certificado importado en ACM. Use este valor en terraform.tfvars:" -ForegroundColor Green
Write-Host "certificate_arn = `"$arn`""
