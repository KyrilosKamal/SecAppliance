//! System discovery + inventory-adjacent OS facts (read-only CIM queries).
use crate::models::ModuleResult;
use crate::powershell::PowerShellExecutor;

pub const DISCOVERY_SCRIPT: &str = r#"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
@{
  hostname = $env:COMPUTERNAME
  caption = $os.Caption
  version = $os.Version
  build_number = $os.BuildNumber
  architecture = $cs.SystemType
  last_boot_time = $os.LastBootUpTime
  domain = $cs.Domain
  manufacturer = $cs.Manufacturer
  model = $cs.Model
} | ConvertTo-Json -Compress -Depth 4
"#;

pub async fn collect_discovery(ex: &PowerShellExecutor) -> ModuleResult {
    ex.run_module("discovery", DISCOVERY_SCRIPT).await
}
