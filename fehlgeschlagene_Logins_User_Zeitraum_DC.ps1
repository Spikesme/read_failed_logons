param(
    [Parameter(Mandatory = $true)]
    [string]$User,            # samAccountName oder DOMÄNE\samAccountName

    [datetime]$Start,         # optional: wenn nicht gesetzt, wird interaktiv abgefragt
    [datetime]$End            # optional: wenn nicht gesetzt, wird interaktiv abgefragt
)

Import-Module ActiveDirectory -ErrorAction Stop

# --- Interaktive Abfrage des Zeitraums, falls nicht per Parameter übergeben ---
if (-not $PSBoundParameters.ContainsKey('Start')) {
    Write-Host "Bitte Startzeit angeben (z.B. 2025-12-01 00:00)."
    $startInput = Read-Host "Startzeit"
    if ([string]::IsNullOrWhiteSpace($startInput)) {
        # Default: 7 Tage zurück, wenn leer gelassen
        $Start = (Get-Date).AddDays(-7)
        Write-Host "Kein Start angegeben, verwende Standard: $Start"
    } else {
        try {
            $Start = [datetime]$startInput
        } catch {
            Write-Error "Ungültiges Start-Datum/-Zeit-Format. Bitte Skript erneut starten und Format wie '2025-12-01 08:00' verwenden."
            return
        }
    }
}

if (-not $PSBoundParameters.ContainsKey('End')) {
    Write-Host "Bitte Endzeit angeben (z.B. 2025-12-17 23:59)."
    Write-Host "Leer lassen für 'jetzt'."
    $endInput = Read-Host "Endzeit"
    if ([string]::IsNullOrWhiteSpace($endInput)) {
        $End = Get-Date
        Write-Host "Kein Ende angegeben, verwende Standard: $End"
    } else {
        try {
            $End = [datetime]$endInput
        } catch {
            Write-Error "Ungültiges End-Datum/-Zeit-Format. Bitte Skript erneut starten und Format wie '2025-12-17 23:59' verwenden."
            return
        }
    }
}

# einfache Plausibilitätsprüfung
if ($End -lt $Start) {
    Write-Error "Endzeit ($End) liegt vor der Startzeit ($Start). Bitte Zeitraum prüfen."
    return
}

# --- Rest wie gehabt, aber ohne automatische Erweiterung des Zeitraums ---

$Sam = $User.Split('\')[-1]
$pdc = (Get-ADDomain).PDCEmulator
$DCs = (Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName)

Write-Host "PDC: $pdc"
Write-Host "Zeitraum: $Start - $End"
Write-Host "Benutzer (sam): $Sam"

$locks = @()

foreach($dc in $DCs){
    try{
        $ev = Get-WinEvent -ComputerName $dc -FilterHashtable @{
            LogName='Security'; Id=4740; StartTime=$Start; EndTime=$End
        } -ErrorAction Stop

        $ev | Where-Object { $_.Properties[0].Value -ieq $Sam } | ForEach-Object {
            $locks += [pscustomobject]@{
                Time           = $_.TimeCreated
                DC             = $dc
                CallerComputer = $_.Properties[1].Value
                TargetUser     = $_.Properties[0].Value
                EventRecordId  = $_.RecordId
            }
        }
    } catch {}
}

if(-not $locks){
    Write-Warning "Keine 4740-Events im angegebenen Zeitraum gefunden."
}

$locks = $locks | Sort-Object Time
$locks | Format-Table -Auto

# Fehlversuche im Umfeld der Lockouts einsammeln (±10 Minuten)
if($locks){
    $ids = 4625,4771,4776
    $fails = @()
    foreach($dc in $DCs){
        foreach($lock in $locks){
            $t0 = $lock.Time.AddMinutes(-10)
            $t1 = $lock.Time.AddMinutes(10)
            try{
                $ev = Get-WinEvent -ComputerName $dc -FilterHashtable @{
                    LogName='Security'; Id=$ids; StartTime=$t0; EndTime=$t1
                } -ErrorAction Stop

                $ev | Where-Object {
                    ($_.Properties | ForEach-Object Value) -contains $Sam
                } | ForEach-Object {
                    $fails += [pscustomobject]@{
                        Time = $_.TimeCreated
                        DC   = $dc
                        Id   = $_.Id
                        Msg  = $_.Message.Substring(0,[Math]::Min(200,$_.Message.Length))
                    }
                }
            } catch {}
        }
    }

    $fails | Sort-Object Time | Format-Table -Auto

    $out = Join-Path $PSScriptRoot ("lockout_{0:yyyyMMdd_HHmmss}_{1}.csv" -f (Get-Date), $Sam)
    $locks | Export-Csv $out -NoTypeInformation
    Write-Host "CSV exportiert: $out"
} else {
    Write-Host "Keine Lockouts gefunden. Prüfe Auditing/Zeitraum."
}
