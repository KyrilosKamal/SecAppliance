//! Inventory: hotfixes, software, services, startup apps, users, admins,
//! logged-on users. Per-section try/catch so partial permission failures
//! are preserved as `errors` instead of losing the whole module.
use crate::models::ModuleResult;
use crate::powershell::PowerShellExecutor;

pub const INVENTORY_SCRIPT: &str = r#"
$r = @{}; $e = @{}
function Section($name, $block) { try { $script:r[$name] = & $block } catch { $script:e[$name] = $_.Exception.Message } }
Section 'hotfixes' { @(Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn) }
Section 'software' { @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                       'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') |
  ForEach-Object { Get-ItemProperty $_ -ErrorAction SilentlyContinue } |
  Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher }
Section 'services' { @(Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, PathName) }
Section 'startup_applications' { @(Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User) }
Section 'local_users' { @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | Select-Object Name, Disabled, FullName) }
Section 'local_administrators' { try { @((Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop).Name) }
                                 catch { @((Get-CimInstance Win32_GroupUser | Where-Object GroupComponent -like '*Administrators*' | ForEach-Object { $_.PartComponent }) | ForEach-Object { ($_ -split '"')[1] }) } }
Section 'logged_on_users' { @(Get-CimInstance Win32_LoggedOnUser | ForEach-Object { $_.Antecedent }) }
@{ data = $r; errors = $e } | ConvertTo-Json -Compress -Depth 6
"#;

pub async fn collect_inventory(ex: &PowerShellExecutor) -> ModuleResult {
    ex.run_module("inventory", INVENTORY_SCRIPT).await
}
