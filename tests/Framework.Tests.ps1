# Proves Pester runs on the host and the role files parse. No AD needed.
BeforeAll {
    $script:repo = Split-Path $PSScriptRoot -Parent
    $script:roles = Import-Csv (Join-Path $repo 'rbac\roles.csv')
    $script:matrix = Import-Csv (Join-Path $repo 'rbac\rbac-matrix.csv')
}
Describe 'RBAC source files' {
    It 'lists the seven onboardable roles in roles.csv (Domain_Admin is built by hand, not onboarded)' {
        ($roles.Role | Sort-Object -Unique) | Should -Be @('Finance_User','Helpdesk','HR_User','Sales_User','Server_Admin','SOC_ReadOnly','Workstation_Admin')
    }
    It 'keeps Domain_Admin out of the onboarding map so no CSV can create a domain admin' {
        $roles.Role | Should -Not -Contain 'Domain_Admin'
    }
    It 'uses GG_ names for every role group' {
        $roles.RoleGroup | ForEach-Object { $_ | Should -BeLike 'GG_*' }
    }
    It 'gives every matrix row a business reason' {
        $matrix | ForEach-Object { $_.BusinessReason | Should -Not -BeNullOrEmpty }
    }
    It 'records the Helpdesk-cannot-edit-Server_Admin rule in the matrix' {
        ($matrix | Where-Object { $_.Role -eq 'Helpdesk' -and $_.Resource -match 'Server_Admin' }).Denied | Should -Match 'Add or remove'
    }
}
