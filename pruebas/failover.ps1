<#
.SYNOPSIS
  Prueba de Alta Disponibilidad: envía peticiones continuas al FQDN y muestra qué nodo responde.
  Mientras corre, detenga UNA instancia en otra ventana:
     aws ec2 stop-instances --instance-ids <id>      (ids en: terraform -chdir=infra output instancias)
  Resultado esperado: las respuestas pasan a venir solo del nodo sano, sin caída del servicio.
.EXAMPLE
  .\pruebas\failover.ps1 -Url https://medinet-far.duckdns.org -Segundos 180
#>
param(
  [Parameter(Mandatory)][string]$Url,
  [int]$Segundos = 180
)
$fin = (Get-Date).AddSeconds($Segundos)
$ok = 0; $fallos = 0; $nodos = @{}
$log = Join-Path $PSScriptRoot ("failover_{0:yyyyMMdd_HHmmss}.log" -f (Get-Date))
while ((Get-Date) -lt $fin) {
  try {
    $r = Invoke-WebRequest "$Url/health" -UseBasicParsing -TimeoutSec 5
    $nodo = [string]$r.Headers['X-Served-By']
    $ok++; $nodos[$nodo] = 1 + [int]$nodos[$nodo]
    $linea = "{0:HH:mm:ss.fff}  {1}  {2}" -f (Get-Date), $r.StatusCode, $nodo
  } catch {
    $fallos++
    $linea = "{0:HH:mm:ss.fff}  FALLO  {1}" -f (Get-Date), $_.Exception.Message
  }
  Write-Host $linea
  Add-Content -Path $log -Value $linea
  Start-Sleep -Milliseconds 500
}
$total = $ok + $fallos
Write-Host "`n===== Resumen =====" -ForegroundColor Cyan
Write-Host ("Peticiones: {0} | OK: {1} | Fallidas: {2} | Disponibilidad: {3:P2}" -f $total, $ok, $fallos, ($(if ($total) { $ok / $total } else { 0 })))
$nodos.GetEnumerator() | ForEach-Object { Write-Host ("  {0}: {1} respuestas" -f $_.Key, $_.Value) }
Write-Host "Registro guardado en $log"
