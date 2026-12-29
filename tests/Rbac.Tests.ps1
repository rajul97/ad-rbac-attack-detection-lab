<#
  Pester 5 tests for the RBAC design. Run on DC01 after 03-Build-Rbac.ps1.
  They check group nesting (AGDLP), the Helpdesk delegation, the planted weakness,
  and who can and cannot do sensitive things.
  Usage: Invoke-Pester -Path .\tests\Rbac.Tests.ps1 -Output Detailed
#>
BeforeDiscovery {
    $script:HasAD = $null -ne (Get-Module -ListAvailable ActiveDirectory)
}
BeforeAll {
    Import-Module ActiveDirectory
    $script:dn = (Get-ADDomain).DistinguishedName
    $script:nb = (Get-ADDomain).NetBIOSName
    function Get-EffectiveMember([string]$Group, [string]$User) {
        (Get-ADGroupMember $Group -Recursive | Where-Object SamAccountName -eq $User).Count -gt 0
    }
    function Test-AceExists([string]$ObjectDN, [string]$Identity, [string]$Right, [string]$Property) {
        $acl = Get-Acl "AD:$ObjectDN"
        $acl.Access | Where-Object {
            $_.IdentityReference -like "*$Identity" -and $_.ActiveDirectoryRights -match $Right
        } | ForEach-Object { $true } | Select-Object -First 1
    }
}

Describe 'AGDLP group model' -Skip:(-not $script:HasAD) {
    It 'puts role group GG_HR_User inside permission group DL_HR_Modify' {
        Get-EffectiveMember 'DL_HR_Modify' 'GG_HR_User' | Should -BeTrue -Because 'role groups nest into permission groups, not the reverse'
    }
    It 'does not put permission group DL_HR_Modify inside role group GG_HR_User' {
        (Get-ADGroupMember 'GG_HR_User' | Where-Object Name -eq 'DL_HR_Modify').Count | Should -Be 0
    }
    It 'nests all six permission groups over their role group' {
        $pairs = @{ DL_HR_Modify='GG_HR_User'; DL_Finance_Modify='GG_Finance_User'; DL_Staff_PasswordReset='GG_Helpdesk'; DL_Workstation_LocalAdmin='GG_Workstation_Admin'; DL_Server_Admin='GG_Server_Admin'; DL_EventLog_Read='GG_SOC_ReadOnly' }
        foreach ($dl in $pairs.Keys) { (Get-ADGroupMember $dl).Name | Should -Contain $pairs[$dl] }
    }
}

Describe 'Shared folder access (allow and deny)' -Skip:(-not $script:HasAD) {
    It 'allows Finance role to change the Finance share' {
        $acl = Get-Acl 'C:\Shares\Finance'
        ($acl.Access | Where-Object { $_.IdentityReference -like "*DL_Finance_Modify" -and $_.FileSystemRights -match 'Modify|Write' }).Count | Should -BeGreaterThan 0
    }
    It 'denies HR any place on the Finance share ACL' {
        $acl = Get-Acl 'C:\Shares\Finance'
        ($acl.Access | Where-Object { $_.IdentityReference -like "*DL_HR_Modify" -or $_.IdentityReference -like "*GG_HR_User" }).Count | Should -Be 0
    }
    It 'denies Finance any place on the HR share ACL' {
        $acl = Get-Acl 'C:\Shares\HR'
        ($acl.Access | Where-Object { $_.IdentityReference -like "*DL_Finance_Modify" -or $_.IdentityReference -like "*GG_Finance_User" }).Count | Should -Be 0
    }
}

Describe 'Helpdesk delegation on Staff OU' -Skip:(-not $script:HasAD) {
    It 'allows Helpdesk to reset passwords on the Staff OU' {
        Test-AceExists "OU=Staff,$dn" 'DL_Staff_PasswordReset' 'ExtendedRight|WriteProperty' | Should -BeTrue
    }
    It 'does not delegate password reset on the Tier0 OU to Helpdesk' {
        $acl = Get-Acl "AD:OU=Tier0,$dn"
        ($acl.Access | Where-Object { $_.IdentityReference -like "*Helpdesk*" -or $_.IdentityReference -like "*DL_Staff_PasswordReset" }).Count | Should -Be 0
    }
    It 'does not delegate password reset on the Tier1 OU to Helpdesk' {
        $acl = Get-Acl "AD:OU=Tier1,$dn"
        ($acl.Access | Where-Object { $_.IdentityReference -like "*Helpdesk*" -or $_.IdentityReference -like "*DL_Staff_PasswordReset" }).Count | Should -Be 0
    }
}

Describe 'Privileged group membership' -Skip:(-not $script:HasAD) {
    It 'keeps Helpdesk out of Server_Admin' {
        Get-EffectiveMember 'GG_Server_Admin' 'GG_Helpdesk' | Should -BeFalse
    }
    It 'keeps Helpdesk out of Domain Admins' {
        (Get-ADGroupMember 'Domain Admins' -Recursive).Name | Should -Not -Contain 'GG_Helpdesk'
    }
    It 'has exactly one role group inside Domain Admins' {
        (Get-ADGroupMember 'Domain Admins' | Where-Object Name -like 'GG_*').Name | Should -Be 'GG_Domain_Admin'
    }
}

Describe 'Planted weakness (documented, expected to be present before the fix)' -Skip:(-not $script:HasAD) {
    It 'lets Helpdesk write the member list of GG_Server_Admin (this is the bug we detect and fix)' {
        $acl = Get-Acl "AD:CN=GG_Server_Admin,OU=Groups,$dn"
        ($acl.Access | Where-Object { $_.IdentityReference -like "*GG_Helpdesk" -and $_.ActiveDirectoryRights -match 'WriteProperty' }).Count | Should -BeGreaterThan 0 -Because 'the lab plants this on purpose; Fix-PlantedWeakness.ps1 removes it and flips this test'
    }
}

Describe 'Service accounts' -Skip:(-not $script:HasAD) {
    It 'has four service accounts, each with an SPN' {
        $svc = Get-ADUser -Filter * -SearchBase "OU=ServiceAccounts,$dn" -Properties ServicePrincipalNames
        $svc.Count | Should -Be 4
        foreach ($s in $svc) { $s.ServicePrincipalNames.Count | Should -BeGreaterThan 0 }
    }
}
