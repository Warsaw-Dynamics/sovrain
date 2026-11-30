//! Log output. A deployment writes one JSON object per line on stdout, the platform's logging contract:
//! `time`, `level`, `message`, `logger`, the request's `ray_id`, and every other field of the event as a key of
//! its own. A developer's terminal keeps the readable form.

use std::fmt;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::tenancy::{Ts, current_ray_id};

/// Installs the process-wide logger; `deployed` is true for the profiles that run on the platform (qa, prod).
pub fn init(deployed: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if deployed {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .event_format(PlatformJson)
            .with_writer(std::io::stdout)
            .init();
        return;
    }
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

struct PlatformJson;

impl<S, N> FormatEvent<S, N> for PlatformJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, _: &FmtContext<'_, S, N>, mut out: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let line = record(event, &Ts::now().to_java_string(), current_ray_id());
        writeln!(out, "{line}")
    }
}

fn record(event: &Event<'_>, time: &str, ray_id: Option<String>) -> Value {
    let mut fields = Map::new();
    event.record(&mut Fields(&mut fields));
    let mut line = Map::new();
    line.insert("time".into(), time.into());
    line.insert("level".into(), event.metadata().level().as_str().to_lowercase().into());
    line.insert("message".into(), fields.remove("message").unwrap_or_default());
    line.insert("logger".into(), event.metadata().target().into());
    if let Some(ray_id) = ray_id {
        line.insert("ray_id".into(), ray_id.into());
    }
    // The contract's own keys win over an event field of the same name.
    for (key, value) in fields {
        line.entry(key).or_insert(value);
    }
    Value::Object(line)
}

struct Fields<'a>(&'a mut Map<String, Value>);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().into(), format!("{value:?}").into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().into(), value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().into(), value.into());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Captured;

        fn make_writer(&'a self) -> Captured {
            self.clone()
        }
    }

    #[test]
    fn should_write_one_json_object_per_event_in_the_platform_shape() {
        // given
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .event_format(PlatformJson)
            .with_writer(captured.clone())
            .finish();

        // when
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                host = "login.acme.test",
                attempt = 3,
                "Issuance failed: \"quoted\"\nsecond line"
            );
        });

        // then
        let text = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            text.lines().count(),
            1,
            "one event is one line, whatever its message holds: {text}"
        );
        let line: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(line["level"], "warn");
        assert_eq!(line["message"], "Issuance failed: \"quoted\"\nsecond line");
        assert_eq!(line["logger"], module_path!());
        assert_eq!(line["host"], "login.acme.test");
        assert_eq!(line["attempt"], 3);
        assert!(line["time"].as_str().unwrap().ends_with('Z'));
        assert!(line.get("ray_id").is_none(), "no request, no ray id");
        assert!(!text.contains('\u{1b}'), "no terminal colours");
    }
}
