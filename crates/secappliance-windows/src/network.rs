//! Network assessment: interfaces, IPs, DNS, gateways, listening ports,
//! firewall profiles, active connections (capped), service correlation.
use crate::models::ModuleResult;
use crate::powershell::PowerShellExecutor;
use serde_json::{json, Value};

pub const NETWORK_SCRIPT: &str = r#"
$r = @{}; $e = @{}
function Section($name, $block) { try { $script:r[$name] = & $block } catch { $script:e[$name] = $_.Exception.Message } }
Section 'interfaces' { @(Get-NetAdapter -ErrorAction Stop | Select-Object Name, Status, MacAddress, LinkSpeed) }
Section 'ip_addresses' { @(Get-NetIPAddress -AddressFamily IPv4, IPv6 -ErrorAction Stop | Select-Object InterfaceAlias, IPAddress, PrefixLength, AddressFamily) }
Section 'dns_servers' { @(Get-DnsClientServerAddress -ErrorAction Stop | Select-Object InterfaceAlias, AddressFamily, ServerAddresses) }
Section 'default_gateways' { @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, NextHop);
                             @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, NextHop) }
Section 'listening_tcp' { @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess) }
Section 'active_connections' { @(Get-NetTCPConnection -ErrorAction Stop | Select-Object -First 500 LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess) }
Section 'firewall_profiles' { @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction) }
Section 'processes' { @(Get-Process | Select-Object Id, Name) }
@{ data = $r; errors = $e } | ConvertTo-Json -Compress -Depth 6
"#;

/// Correlate listening ports with owning processes — plain evidence the
/// findings/report engine can consume (port, protocol, service hints).
pub fn correlate_services(data: &Value) -> Vec<Value> {
    let inner = data.get("data").unwrap_or(data);
    let proc_name = |pid: &Value| -> Option<String> {
        inner
            .get("processes")
            .and_then(|p| p.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|e| e.get("Id") == Some(pid))
                    .and_then(|e| e.get("Name"))
                    .and_then(|n| n.as_str())
            })
            .map(str::to_string)
    };
    let Some(listening) = inner.get("listening_tcp").and_then(|v| v.as_array()) else {
        return vec![];
    };
    listening
        .iter()
        .filter_map(|e| {
            let port = e.get("LocalPort")?.as_u64()?;
            let pid = e.get("OwningProcess").cloned().unwrap_or(Value::Null);
            Some(json!({
                "port": port, "protocol": "tcp",
                "local_address": e.get("LocalAddress").and_then(|v| v.as_str()),
                "pid": pid, "process": proc_name(&pid),
                "source": "windows-ssh",
            }))
        })
        .collect()
}

pub async fn collect_network(ex: &PowerShellExecutor) -> ModuleResult {
    let mut m = ex.run_module("network", NETWORK_SCRIPT).await;
    if m.status.ok() {
        if let Some(d) = m.data.clone() {
            let services = correlate_services(&d);
            if let Some(obj) = m.data.as_mut().and_then(|v| v.as_object_mut()) {
                obj.insert("correlated_services".into(), Value::Array(services));
            }
            let _ = d;
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correlation_maps_pid_to_process() {
        let data = json!({"data": {
            "listening_tcp": [{"LocalAddress":"0.0.0.0","LocalPort":445,"OwningProcess":4}],
            "processes": [{"Id":4,"Name":"System"}]}});
        let s = correlate_services(&data);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["port"], 445);
        assert_eq!(s[0]["process"], "System");
        assert_eq!(s[0]["source"], "windows-ssh");
    }
}
