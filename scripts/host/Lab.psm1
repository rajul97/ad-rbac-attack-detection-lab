# Helper functions that run on the host PC.
# Secrets are read from a private folder outside this repo. They are never printed.
$script:VBox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$script:Private = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\private')).Path
$script:AllowedTargets = @{ DC01 = '192.168.56.10'; PC01 = '192.168.56.20' }

function Assert-LabTarget {
    # Stops if the VM name is not one of the two lab machines.
    param([Parameter(Mandatory)][string]$Name)
    if (-not $script:AllowedTargets.ContainsKey($Name)) { throw "'$Name' is not a lab VM." }
}

function Copy-ToGuest {
    param([string]$VM, [string]$Path, [string]$Destination, [string]$User = 'Administrator', [string]$Domain, [string]$PasswordFile = "$script:Private\labadmin.pw")
    Assert-LabTarget $VM
    $login = @('--username', $User, '--passwordfile', $PasswordFile)
    if ($Domain) { $login += @('--domain', $Domain) }
    & $script:VBox guestcontrol $VM copyto @login --target-directory $Destination $Path
    if ($LASTEXITCODE) { throw "Copy to $VM failed." }
}

function Copy-FromGuest {
    param([string]$VM, [string]$Path, [string]$Destination, [string]$User = 'Administrator', [string]$Domain, [string]$PasswordFile = "$script:Private\labadmin.pw")
    Assert-LabTarget $VM
    $login = @('--username', $User, '--passwordfile', $PasswordFile)
    if ($Domain) { $login += @('--domain', $Domain) }
    & $script:VBox guestcontrol $VM copyfrom @login --target-directory $Destination $Path
    if ($LASTEXITCODE) { throw "Copy from $VM failed." }
}

function Invoke-Guest {
    # Runs PowerShell inside a lab VM and returns the text output.
    param([string]$VM, [string]$Command, [string]$User = 'Administrator', [string]$Domain, [string]$PasswordFile = "$script:Private\labadmin.pw", [int]$TimeoutSec = 900)
    Assert-LabTarget $VM
    $login = @('--username', $User, '--passwordfile', $PasswordFile)
    if ($Domain) { $login += @('--domain', $Domain) }
    & $script:VBox guestcontrol $VM run @login --timeout ($TimeoutSec * 1000) --wait-stdout --wait-stderr `
        --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -- powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $Command
}

Export-ModuleMember -Function *-*
