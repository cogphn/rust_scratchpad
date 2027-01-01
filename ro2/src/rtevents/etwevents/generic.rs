//! Config-driven ("generic") ETW capture.
//!
//! Every provider listed in `etw_config.json` is built into a `Provider` here and every event it
//! emits is recorded as a `GenericEventRecord`: the whole event is serialized to JSON with
//! ferrisetw's `EventSerializer` (schema properties decoded by TDH), so no per-provider Rust code
//! is needed. Requires the `serde` feature of ferrisetw (see Cargo.toml).

use std::sync::Arc;

use chrono::Utc;
use ferrisetw::provider::{EventFilter, Provider, TraceFlags};
use ferrisetw::schema::Schema;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::{EventRecord, EventSerializer, EventSerializerOptions};

use super::config::{EtwConfig, ProviderConfig};
use crate::rtevents::{cache, get_hostname};

/// One `Provider` per enabled configured entry: guid, optional event-id filter, optional
/// process-start-key trace flag, and the generic capture callback.
pub fn build_providers(cfg: &EtwConfig) -> Vec<Provider> {
    cfg.enabled_providers()
        .into_iter()
        .map(|pc| {
            let pc = Arc::new(pc.clone());
            let mut builder = Provider::by_guid(pc.guid.as_str());
            if !pc.event_ids.is_empty() {
                builder = builder.add_filter(EventFilter::ByEventIds(pc.event_ids.clone()));
            }
            if pc.process_start_key {
                builder = builder.trace_flags(TraceFlags::EVENT_ENABLE_PROPERTY_PROCESS_START_KEY);
            }
            builder.add_callback(callback(Arc::clone(&pc))).build()
        })
        .collect()
}

fn callback(
    cfg: Arc<ProviderConfig>,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    move |record: &EventRecord, schema_locator: &SchemaLocator| match schema_locator.event_schema(record) {
        Err(err) => {
            println!(
                "Unable to get the ETW schema for a {} event: {:?}",
                cfg.provider, err
            );
        }
        Ok(schema) => record_generic_event(&cfg, &schema, record),
    }
}

fn record_generic_event(cfg: &ProviderConfig, schema: &Schema, record: &EventRecord) {
    let opts = EventSerializerOptions {
        include_schema: false,
        include_header: false,
        include_extended_data: false,
        fail_unimplemented: false,
    };
    let rawevent = match serde_json::to_string(&EventSerializer::new(record, schema, opts)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "[!] config parser 'generic': cannot serialize event {} from {}: {e}",
                record.event_id(),
                cfg.provider
            );
            return;
        }
    };

    let er = cache::GenericEventRecord {
        id: None,
        ts: Utc::now().naive_utc(),
        ts_type: cfg.ts_type_string(),
        src: cfg.src_string(),
        host: get_hostname(),
        context1: record.event_id().to_string(),
        context1_attrib: "event_id".to_string(),
        context2: schema.provider_name(),
        context2_attrib: "provider_name".to_string(),
        context3: cfg.event_name(record.event_id()),
        context3_attrib: "event_name".to_string(),
        rawevent,
    };

    cache::get_new_runtime()
        .expect("[!] could not get cache runtime")
        .spawn(async move {
            cache::insert_event(&er).await.ok();
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_one_provider_per_config_entry_with_filter_and_flag() {
        let providers = build_providers(&EtwConfig::default_config());
        assert_eq!(providers.len(), 5);
        // [0] Microsoft-Windows-DNS-Client: filtered + process-start-key flag
        assert_eq!(providers[0].filters().len(), 1);
        assert!(providers[0]
            .trace_flags()
            .contains(TraceFlags::EVENT_ENABLE_PROPERTY_PROCESS_START_KEY));
        assert_eq!(
            providers[0].guid(),
            Provider::by_guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d")
                .build()
                .guid()
        );
        // [1] Microsoft-Windows-Windows Defender: filtered, no flags
        assert_eq!(providers[1].filters().len(), 1);
        assert!(providers[1].trace_flags().is_empty());
        assert_eq!(
            providers[1].guid(),
            Provider::by_guid("11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78")
                .build()
                .guid()
        );
        // [2] TCPIP: 1 filter + flag; [3] Kernel-Registry and [4] Kernel-File: 1 filter, no flag
        assert_eq!(providers[2].filters().len(), 1);
        assert!(providers[2]
            .trace_flags()
            .contains(TraceFlags::EVENT_ENABLE_PROPERTY_PROCESS_START_KEY));
        assert_eq!(providers[3].filters().len(), 1);
        assert!(providers[3].trace_flags().is_empty());
        assert_eq!(providers[4].filters().len(), 1);
        assert!(providers[4].trace_flags().is_empty());
        assert_eq!(
            providers[4].guid(),
            Provider::by_guid("edd08927-9cc4-4e65-b970-c2560fb5c289")
                .build()
                .guid()
        );
    }

    #[test]
    fn disabled_provider_is_not_built() {
        let json = r#"{"providers":[{"provider":"Microsoft-Windows-Kernel-Process","guid":"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716","parser":"generic","enabled":false}]}"#;
        let cfg = EtwConfig::from_json_str(json).unwrap();
        assert_eq!(cfg.providers.len(), 1);
        assert!(build_providers(&cfg).is_empty());
    }

    #[test]
    fn provider_without_event_ids_or_flag_gets_neither() {
        let json = r#"{"providers":[{"provider":"Microsoft-Windows-Kernel-Process","guid":"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716","parser":"generic"}]}"#;
        let cfg = EtwConfig::from_json_str(json).unwrap();
        let providers = build_providers(&cfg);
        assert_eq!(providers.len(), 1);
        assert!(providers[0].filters().is_empty());
        assert!(providers[0].trace_flags().is_empty());
    }
}
