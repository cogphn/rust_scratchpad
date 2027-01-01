//! Config-driven ETW capture.
//!
//! `etw_config.json` lists the providers to collect. A provider entry is added to the ETW trace by
//! `rtevents::etwevents::generic::build_providers`; the `parser` field names the capture strategy and
//! the only strategy implemented so far is `generic` (serialize every event property to JSON).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// The shipped config, embedded at compile time. Used when no config file is found at runtime.
pub const DEFAULT_CONFIG_JSON: &str = include_str!("../../../etw_config.json");
pub const CONFIG_PATH_ENV: &str = "ROBS_ETW_CONFIG";
pub const CONFIG_PATH_DEFAULT: &str = "etw_config.json";

/// Capture strategies that a config entry is allowed to name.
pub const SUPPORTED_PARSERS: &[&str] = &["generic"];

/// `8-4-4-4-12` hex form, 36 chars. `ferrisetw`'s `Provider::by_guid(&str)` panics otherwise.
pub fn is_valid_guid_str(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    s.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// ETW provider name, e.g. "Microsoft-Windows-DNS-Client". Used for display and to derive `src`.
    pub provider: String,
    /// Provider GUID, 8-4-4-4-12 hex.
    pub guid: String,
    /// Capture strategy key, see `SUPPORTED_PARSERS`.
    pub parser: String,
    /// Cache `src` column. Derived as `ETW_<PROVIDER_UPPER_UNDERSCORED>` when omitted.
    #[serde(default)]
    pub src: Option<String>,
    /// Cache `ts_type` column. Defaults to `etw_timestamp`.
    #[serde(default)]
    pub ts_type: Option<String>,
    /// ETW event ids to collect. Empty means "no server-side filter" (firehose).
    #[serde(default)]
    pub event_ids: Vec<u16>,
    /// event id -> event_desc recorded in `context3`.
    #[serde(default)]
    pub event_names: HashMap<u16, String>,
    /// Whether this entry is started. Defaults to true; set `false` to keep the entry in the config
    /// file without running it.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Sets TraceFlags::EVENT_ENABLE_PROPERTY_PROCESS_START_KEY on the provider.
    #[serde(default)]
    pub process_start_key: bool,
}

fn default_true() -> bool {
    true
}

impl ProviderConfig {
    pub fn event_name(&self, event_id: u16) -> String {
        self.event_names
            .get(&event_id)
            .cloned()
            .unwrap_or_else(|| "not_tracked".to_string())
    }

    pub fn src_string(&self) -> String {
        self.src.clone().unwrap_or_else(|| {
            format!(
                "ETW_{}",
                self.provider.to_ascii_uppercase().replace(['-', ' '], "_")
            )
        })
    }

    pub fn ts_type_string(&self) -> String {
        self.ts_type
            .clone()
            .unwrap_or_else(|| "etw_timestamp".to_string())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct EtwConfig {
    pub providers: Vec<ProviderConfig>,
}

impl EtwConfig {
    /// Parse JSON and validate. Errors are human-readable strings.
    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let cfg: EtwConfig =
            serde_json::from_str(s).map_err(|e| format!("invalid ETW config JSON: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The embedded `etw_config.json`.
    pub fn default_config() -> Self {
        Self::from_json_str(DEFAULT_CONFIG_JSON).expect("embedded etw_config.json is invalid")
    }

    /// Enabled provider entries, in config order. Disabled entries (`"enabled": false`) are validated
    /// like any other but never started.
    pub fn enabled_providers(&self) -> Vec<&ProviderConfig> {
        self.providers.iter().filter(|p| p.enabled).collect()
    }

    /// Resolution order: explicit path -> $ROBS_ETW_CONFIG -> ./etw_config.json -> embedded default.
    /// Returns the config and a label describing where it came from.
    pub fn load(path: Option<&str>) -> Result<(Self, String), String> {
        let chosen: Option<String> = path
            .map(|s| s.to_string())
            .or_else(|| std::env::var(CONFIG_PATH_ENV).ok().filter(|s| !s.is_empty()));

        if let Some(p) = chosen {
            let raw = std::fs::read_to_string(&p)
                .map_err(|e| format!("cannot read ETW config '{p}': {e}"))?;
            let cfg = Self::from_json_str(&raw).map_err(|e| format!("{e} (file: {p})"))?;
            return Ok((cfg, p));
        }

        if std::path::Path::new(CONFIG_PATH_DEFAULT).exists() {
            let raw = std::fs::read_to_string(CONFIG_PATH_DEFAULT)
                .map_err(|e| format!("cannot read ETW config '{CONFIG_PATH_DEFAULT}': {e}"))?;
            let cfg = Self::from_json_str(&raw)
                .map_err(|e| format!("{e} (file: {CONFIG_PATH_DEFAULT})"))?;
            return Ok((cfg, CONFIG_PATH_DEFAULT.to_string()));
        }

        Ok((Self::default_config(), "embedded default".to_string()))
    }

    /// Non-empty providers, well-formed unique guids, supported parser key, no duplicate event ids.
    pub fn validate(&self) -> Result<(), String> {
        if self.providers.is_empty() {
            return Err("ETW config: 'providers' must not be empty".to_string());
        }
        let mut seen_guids = std::collections::HashSet::new();
        for p in &self.providers {
            if !is_valid_guid_str(&p.guid) {
                return Err(format!(
                    "ETW config: provider '{}' has invalid guid '{}' (expected 8-4-4-4-12 hex)",
                    p.provider, p.guid
                ));
            }
            if !seen_guids.insert(p.guid.to_ascii_lowercase()) {
                return Err(format!(
                    "ETW config: provider '{}' duplicates guid '{}'",
                    p.provider, p.guid
                ));
            }
            if !SUPPORTED_PARSERS.contains(&p.parser.as_str()) {
                return Err(format!(
                    "ETW config: provider '{}' uses unsupported parser '{}' (supported: {:?})",
                    p.provider, p.parser, SUPPORTED_PARSERS
                ));
            }
            let mut seen_ids = std::collections::HashSet::new();
            for id in &p.event_ids {
                if !seen_ids.insert(*id) {
                    return Err(format!(
                        "ETW config: provider '{}' lists event id {} twice",
                        p.provider, id
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_guid_str_accepts_dashed_guids() {
        assert!(is_valid_guid_str("1c95126e-7eea-49a9-a3fe-a378b03ddb4d"));
        assert!(is_valid_guid_str("2F07E2EE-15DB-40F1-90EF-9D7BA282188A"));
        assert!(!is_valid_guid_str("1c95126e7eea49a9a3fea378b03ddb4d"));
        assert!(!is_valid_guid_str("1c95126e-7eea-49a9-a3fe-a378b03ddb4z"));
        assert!(!is_valid_guid_str("1c95126e7-eea-49a9-a3fe-a378b03ddb4d"));
        assert!(!is_valid_guid_str("0x70eb4f03_c1de_4f73_a051_33d13d5413bd"));
        assert!(!is_valid_guid_str(""));
    }

    #[test]
    fn default_config_describes_dns_client() {
        let cfg = EtwConfig::default_config();
        assert_eq!(cfg.providers.len(), 5);
        let dns = cfg
            .providers
            .iter()
            .find(|p| p.provider == "Microsoft-Windows-DNS-Client")
            .expect("DNS-Client entry missing from etw_config.json");
        assert_eq!(dns.guid, "1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        assert_eq!(dns.parser, "generic");
        assert_eq!(dns.src_string(), "ETW_MSWINDNS");
        assert_eq!(dns.ts_type_string(), "dnsevent_timestamp");
        assert_eq!(
            dns.event_ids,
            vec![1001, 3006, 3008, 3009, 3010, 3011, 3013, 3016, 3018, 3019, 3020]
        );
        assert_eq!(dns.event_name(1001), "DnsServerForInterface");
        assert_eq!(dns.event_name(3006), "task_03006");
        assert_eq!(dns.event_name(9999), "not_tracked");
        assert!(dns.process_start_key);

        let defender = cfg
            .providers
            .iter()
            .find(|p| p.provider == "Microsoft-Windows-Windows Defender")
            .expect("Windows Defender entry missing from etw_config.json");
        assert_eq!(defender.guid, "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78");
        assert_eq!(defender.parser, "generic");
        assert_eq!(defender.src_string(), "ETW_WIN_DEFENDER");
        // 101 + the manifest-defined ids in 1000..=1160 (40 total; the ETW event-id filter caps at 64)
        assert_eq!(defender.event_ids.len(), 40);
        assert_eq!(defender.event_ids[0], 101);
        assert!(defender.event_ids.contains(&1116));
        assert_eq!(*defender.event_ids.last().unwrap(), 1160);
        assert!(!defender.process_start_key);

        let tcp = cfg
            .providers
            .iter()
            .find(|p| p.provider == "Microsoft-Windows-TCPIP")
            .expect("TCPIP entry missing from etw_config.json");
        assert_eq!(tcp.guid, "2f07e2ee-15db-40f1-90ef-9d7ba282188a");
        assert_eq!(tcp.src_string(), "ETW_MSWINTCP");
        assert_eq!(tcp.ts_type_string(), "netevent_timestamp");
        assert_eq!(tcp.event_ids, vec![1002]);
        assert_eq!(tcp.event_name(1002), "TcpRequestConnect");
        assert_eq!(tcp.event_name(4242), "not_tracked");
        assert!(tcp.process_start_key);

        let reg = cfg
            .providers
            .iter()
            .find(|p| p.provider == "Microsoft-Windows-Kernel-Registry")
            .expect("Kernel-Registry entry missing from etw_config.json");
        assert_eq!(reg.guid, "70eb4f03-c1de-4f73-a051-33d13d5413bd");
        assert_eq!(reg.src_string(), "ETW_MSWINREG");
        assert_eq!(reg.ts_type_string(), "regevent_timestamp");
        assert_eq!(reg.event_ids, vec![1, 3, 5, 6]);
        assert_eq!(reg.event_name(5), "task_0SetValueKey");
        assert!(!reg.process_start_key);

        let file = cfg
            .providers
            .iter()
            .find(|p| p.provider == "Microsoft-Windows-Kernel-File")
            .expect("Kernel-File entry missing from etw_config.json");
        assert_eq!(file.guid, "edd08927-9cc4-4e65-b970-c2560fb5c289");
        assert_eq!(file.src_string(), "ETW_MSWINFILE");
        assert_eq!(file.ts_type_string(), "filevent_timestamp");
        assert_eq!(file.event_ids, vec![26, 28, 30]);
        assert_eq!(file.event_name(30), "CreateNewFile");
        assert!(!file.process_start_key);
    }

    #[test]
    fn parses_provider_from_json() {
        let json = r#"{"providers":[{"provider":"Microsoft-Windows-Kernel-File","guid":"edd08927-9cc4-4e65-b970-c2560fb5c289","parser":"generic","event_ids":[30],"event_names":{"30":"CreateNewFile"}}]}"#;
        let cfg = EtwConfig::from_json_str(json).unwrap();
        let p = &cfg.providers[0];
        assert_eq!(p.provider, "Microsoft-Windows-Kernel-File");
        assert_eq!(p.parser, "generic");
        assert_eq!(p.event_ids, vec![30]);
        assert_eq!(p.event_name(30), "CreateNewFile");
        assert!(!p.process_start_key);
    }

    #[test]
    fn omitted_fields_use_defaults() {
        let json = r#"{"providers":[{"provider":"Microsoft-Windows-Kernel-Process","guid":"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716","parser":"generic"}]}"#;
        let cfg = EtwConfig::from_json_str(json).unwrap();
        let p = &cfg.providers[0];
        assert!(p.event_ids.is_empty());
        assert!(p.event_names.is_empty());
        assert!(p.enabled); // enabled unless the entry says otherwise
        assert!(!p.process_start_key);
        assert_eq!(p.event_name(5), "not_tracked");
        assert_eq!(p.src_string(), "ETW_MICROSOFT_WINDOWS_KERNEL_PROCESS");
        assert_eq!(p.ts_type_string(), "etw_timestamp");
    }

    #[test]
    fn rejects_invalid_configs() {
        // empty provider list
        assert!(EtwConfig::from_json_str(r#"{"providers":[]}"#).is_err());
        // malformed guid
        assert!(EtwConfig::from_json_str(
            r#"{"providers":[{"provider":"P","guid":"nope","parser":"generic"}]}"#
        )
        .is_err());
        // unsupported parser key
        let err = EtwConfig::from_json_str(
            r#"{"providers":[{"provider":"P","guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","parser":"dns"}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("unsupported parser"), "unexpected error: {err}");
        // duplicate event id
        assert!(EtwConfig::from_json_str(
            r#"{"providers":[{"provider":"P","guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","parser":"generic","event_ids":[30,30]}]}"#
        )
        .is_err());
        // duplicate guid, differing only by case
        assert!(EtwConfig::from_json_str(
            r#"{"providers":[{"provider":"P","guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","parser":"generic"},{"provider":"Q","guid":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","parser":"generic"}]}"#
        )
        .is_err());
        // typo'd field is rejected, not silently ignored
        assert!(EtwConfig::from_json_str(
            r#"{"providers":[{"provider":"P","guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","parser":"generic","event_idz":[30]}]}"#
        )
        .is_err());
        // not JSON at all
        assert!(EtwConfig::from_json_str("providers: []").is_err());
    }

    #[test]
    fn disabled_entries_are_validated_but_not_enabled() {
        let json = r#"{"providers":[
            {"provider":"Microsoft-Windows-DNS-Client","guid":"1c95126e-7eea-49a9-a3fe-a378b03ddb4d","parser":"generic"},
            {"provider":"Microsoft-Windows-Windows Defender","guid":"11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78","parser":"generic","enabled":false}
        ]}"#;
        let cfg = EtwConfig::from_json_str(json).unwrap();
        // the disabled entry stays in the config ...
        assert_eq!(cfg.providers.len(), 2);
        assert!(cfg.providers[0].enabled);
        assert!(!cfg.providers[1].enabled);
        // ... but only the enabled one is started
        let enabled: Vec<&str> = cfg.enabled_providers().iter().map(|p| p.provider.as_str()).collect();
        assert_eq!(enabled, vec!["Microsoft-Windows-DNS-Client"]);

        // a broken disabled entry is still rejected (typos do not hide behind "enabled": false)
        let bad = r#"{"providers":[{"provider":"P","guid":"nope","parser":"generic","enabled":false}]}"#;
        assert!(EtwConfig::from_json_str(bad).is_err());
        // all entries disabled is allowed (captures nothing)
        let none = r#"{"providers":[{"provider":"P","guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","parser":"generic","enabled":false}]}"#;
        assert!(EtwConfig::from_json_str(none).unwrap().enabled_providers().is_empty());
    }

    #[test]
    fn shipped_config_file_matches_embedded_default() {
        let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/etw_config.json")).unwrap();
        let cfg = EtwConfig::from_json_str(&raw).unwrap();
        assert_eq!(cfg, EtwConfig::default_config());
    }

    #[test]
    fn load_with_explicit_path_reads_file() {
        let p = concat!(env!("CARGO_MANIFEST_DIR"), "/etw_config.json");
        let (cfg, source) = EtwConfig::load(Some(p)).unwrap();
        assert_eq!(source, p);
        assert_eq!(cfg, EtwConfig::default_config());

        let err = EtwConfig::load(Some("does/not/exist.json")).unwrap_err();
        assert!(err.contains("cannot read ETW config"), "unexpected error: {err}");
    }
}
