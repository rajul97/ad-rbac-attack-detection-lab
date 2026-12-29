<#
.SYNOPSIS
  Creates DC01 and PC01 in VirtualBox with an unattended Windows install.
.NOTES
  Both VMs use one host-only network card, so they have no internet access.
  The administrator password comes from a file outside this repo.
#>
param(
    [Parameter(Mandatory)][ValidateSet('DC01', 'PC01')][string]$Name,
    [string]$LabRoot = 'C:\Users\Public\ad-rbac-lab',
    [Parameter(Mandatory)][string]$PasswordFile,
    [string]$HostOnlyAdapter = 'VirtualBox Host-Only Ethernet Adapter'
)
$ErrorActionPreference = 'Stop'
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$spec = @{
    # Evaluation media needs NO product key. The image index alone selects the edition.
    # (A key block in the unattended answer file is what breaks the eval install, so we omit it.)
    DC01 = @{ Os = 'Windows2022_64'; Ram = 2560; Cpu = 2; Disk = 50000; Iso = 'ws2022-eval.iso'; Image = 2 }  # Server 2022 Standard (Desktop) Evaluation
    PC01 = @{ Os = 'Windows11_64'; Ram = 4096; Cpu = 4; Disk = 64000; Iso = 'win11-ent-eval.iso'; Image = 1 }  # Windows 11 Enterprise Evaluation
}[$Name]

function Invoke-VBox { & $vbox @args; if ($LASTEXITCODE) { throw "VBoxManage $($args[0]) failed." } }

Invoke-VBox createvm --name $Name --ostype $spec.Os --basefolder $LabRoot --register
Invoke-VBox modifyvm $Name --memory $spec.Ram --cpus $spec.Cpu --vram 64 --graphicscontroller vboxsvga --audio-enabled off --nic1 hostonly --host-only-adapter1 $HostOnlyAdapter --boot1 dvd --boot2 disk --boot3 none
if ($Name -eq 'PC01') { Invoke-VBox modifyvm $Name --firmware efi --tpm-type 2.0 }
$disk = Join-Path $LabRoot "$Name\$Name.vdi"
Invoke-VBox createmedium disk --filename $disk --size $spec.Disk --variant Standard
Invoke-VBox storagectl $Name --name SATA --add sata --controller IntelAhci --portcount 3
Invoke-VBox storageattach $Name --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
Invoke-VBox unattended install $Name --iso (Join-Path $LabRoot "iso\$($spec.Iso)") --image-index $spec.Image `
    --user labadmin --user-password-file $PasswordFile --admin-password-file $PasswordFile `
    --key $spec.Key --hostname "$($Name.ToLower()).lab.local" --locale en_GB --country GB --time-zone 'GMT Standard Time' --install-additions --start-vm headless
