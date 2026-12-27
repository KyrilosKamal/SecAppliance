//! Windows security assessment. A setting becomes a Finding ONLY via the
//! explicit evidence rules in `assess_security` — raw collected values are
//! data, not verdicts.
use crate::models::ModuleResult;
use crate::powershell::PowerShellExecutor;
use secappliance_core::{Finding, Severity};
use serde_json::{json, Value};

pub const SECURITY_SCRIPT: &str = r#"
$r = @{}; $e = @{}
function Section($name, $block) { try { $script:r[$name] = & $block } catch { $script:e[$name] = $_.Exception.Message } }
Section 'defender' { $s = Get-MpComputerStatus -ErrorAction Stop; $s | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, AntispywareEnabled, AMServiceEnabled }
Section 'firewall_profiles' { @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled) }
Section 'security_services' { @('WinDefend','WdNisSvc','MpsSvc','BFE','wuauserv') | ForEach-Object {
  $svc = Get-Service $_ -ErrorAction SilentlyContinue; if ($svc) { @{ Name = $_; Status = $svc.Status.ToString() } } } }
Section 'uac' { $k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
  @{ EnableLUA = $k.EnableLUA; ConsentPromptBehaviorAdmin = $k.ConsentPromptBehaviorAdmin; PromptOnSecureDesktop = $k.PromptOnSecureDesktop } }
Section 'rdp' { $k = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
  $nla = $null; try { $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication } catch {}
  @{ fDenyTSConnections = $k.fDenyTSConnections; UserAuthentication = $nla } }
Section 'smb_server' { $c = Get-SmbServerConfiguration -ErrorAction Stop
  @{ EnableSMB1Protocol = [bool]$c.EnableSMB1Protocol; EnableSMB2Protocol = [bool]$c.EnableSMB2Protocol;
     EncryptData = [bool]$c.EncryptData; RejectUnencryptedAccess = [bool]$c.RejectUnencryptedAccess } }
Section 'schannel' { $out = @{}; foreach ($p in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3') {
  $path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\Server"
  if (Test-Path $path) { $out[$p] = (Get-ItemProperty $path).Enabled } else { $out[$p] = $null } }; $out }
Section 'audit_policy' { (& auditpol.exe /get /category:* 2>&1) -join "`n" }
@{ data = $r; errors = $e } | ConvertTo-Json -Compress -Depth 6
"#;

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|i| i != 0),
        _ => None,
    }
}

fn sec_at<'a>(data: &'a Value, name: &str) -> Option<&'a Value> {
    data.get("data")
        .and_then(|d| d.get(name))
        .or_else(|| data.get(name))
}

/// Evidence-based rules. Missing/errored sections produce no finding.
pub fn assess_security(data: &Value, host: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut mk = |rule: &str, title: &str, sev: Severity, evidence: Value, rem: &str| {
        let mut f = Finding::new(title, sev);
        f.description = format!("Detected by rule {rule} from collected Windows configuration.");
        f.remediation = rem.into();
        f.host_ip = Some(host.into());
        f.evidence = evidence;
        f.source = "windows-security".into();
        out.push(f);
    };
    if let Some(d) = sec_at(data, "defender") {
        if as_bool(d.get("RealTimeProtectionEnabled").unwrap_or(&Value::Null)) == Some(false) {
            mk(
                "defender_realtime_off",
                "Windows Defender Real-Time Protection Disabled",
                Severity::High,
                json!({"defender": d}),
                "Enable real-time protection in Windows Security / Group Policy.",
            );
        } else if as_bool(d.get("AntivirusEnabled").unwrap_or(&Value::Null)) == Some(false) {
            mk(
                "defender_antivirus_off",
                "Windows Defender Antivirus Disabled",
                Severity::High,
                json!({"defender": d}),
                "Enable Microsoft Defender Antivirus.",
            );
        }
    }
    if let Some(profiles) = sec_at(data, "firewall_profiles").and_then(|v| v.as_array()) {
        for p in profiles {
            if as_bool(p.get("Enabled").unwrap_or(&Value::Null)) == Some(false) {
                mk(
                    "firewall_profile_disabled",
                    "Windows Firewall Profile Disabled",
                    Severity::Medium,
                    json!({"profile": p}),
                    "Enable the firewall profile (Domain/Private/Public) in policy.",
                );
            }
        }
    }
    if let Some(uac) = sec_at(data, "uac") {
        if as_bool(uac.get("EnableLUA").unwrap_or(&Value::Null)) == Some(false) {
            mk(
                "uac_disabled",
                "UAC Disabled (EnableLUA=0)",
                Severity::Medium,
                json!({"uac": uac}),
                "Re-enable UAC (EnableLUA=1) via Group Policy.",
            );
        }
    }
    if let Some(rdp) = sec_at(data, "rdp") {
        let enabled = as_bool(rdp.get("fDenyTSConnections").unwrap_or(&Value::Null)) == Some(false);
        if enabled && as_bool(rdp.get("UserAuthentication").unwrap_or(&Value::Null)) == Some(false)
        {
            mk(
                "rdp_nla_disabled",
                "RDP Enabled Without Network Level Authentication",
                Severity::Medium,
                json!({"rdp": rdp}),
                "Require NLA for RDP (UserAuthentication=1) and restrict RDP by firewall.",
            );
        }
    }
    if let Some(smb) = sec_at(data, "smb_server") {
        if as_bool(smb.get("EnableSMB1Protocol").unwrap_or(&Value::Null)) == Some(true) {
            mk(
                "smb1_enabled",
                "SMBv1 Protocol Enabled",
                Severity::High,
                json!({"smb_server": smb}),
                "Disable SMBv1 (EnableSMB1Protocol=false).",
            );
        }
        if as_bool(smb.get("RejectUnencryptedAccess").unwrap_or(&Value::Null)) == Some(false) {
            mk(
                "smb_unencrypted_not_rejected",
                "SMB Server Does Not Reject Unencrypted Access",
                Severity::Low,
                json!({"smb_server": smb}),
                "Set RejectUnencryptedAccess=true once clients support SMB signing/encryption.",
            );
        }
    }
    if let Some(sch) = sec_at(data, "schannel") {
        if let Some(obj) = sch.as_object() {
            for proto in ["SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"] {
                if let Some(v) = obj.get(proto) {
                    if as_bool(v) == Some(true) {
                        mk(
                            "tls_legacy_enabled",
                            &format!("Legacy TLS Protocol Explicitly Enabled: {proto}"),
                            Severity::Medium,
                            json!({"protocol": proto, "enabled": v}),
                            "Disable legacy protocols in SCHANNEL; require TLS 1.2+.",
                        );
                    }
                }
            }
        }
    }
    out
}

pub async fn collect_security(ex: &PowerShellExecutor) -> ModuleResult {
    ex.run_module("security", SECURITY_SCRIPT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_require_evidence() {
        // No data -> no findings (never guess).
        assert!(assess_security(&json!({}), "h").is_empty());
        assert!(assess_security(
            &json!({"data":{"defender":{"RealTimeProtectionEnabled":true}}}),
            "h"
        )
        .is_empty());
        let bad = json!({"data":{
            "defender":{"RealTimeProtectionEnabled":false},
            "uac":{"EnableLUA":0},
            "smb_server":{"EnableSMB1Protocol":true,"RejectUnencryptedAccess":false},
            "schannel":{"TLS 1.0":1,"TLS 1.2":null},
            "rdp":{"fDenyTSConnections":0,"UserAuthentication":0},
            "firewall_profiles":[{"Name":"Public","Enabled":false}]}});
        let f = assess_security(&bad, "10.0.0.9");
        let titles: Vec<_> = f.iter().map(|x| x.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("Real-Time")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("UAC")));
        assert!(titles.iter().any(|t| t.contains("SMBv1")));
        assert!(titles
            .iter()
            .any(|t| t.contains("SMB Server Does Not Reject")));
        assert!(titles.iter().any(|t| t.contains("Legacy TLS")));
        assert!(titles
            .iter()
            .any(|t| t.contains("Network Level Authentication")));
        assert!(titles.iter().any(|t| t.contains("Firewall Profile")));
        assert_eq!(f.len(), 7); // defender, uac, smb1, smb-reject, tls, rdp-nla, firewall
        assert!(f.iter().all(|x| x.host_ip.as_deref() == Some("10.0.0.9")));
    }
}
