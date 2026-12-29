//! `tracing_subscriber` layer feeding `DEBUG+` events into [`super::FlightRecorder`]
//! (`P0-T11`, `R1-T02`, `C1-028`, `C1-033`).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use super::{
    FlightEvent, FlightRecorder, MAX_FLIGHT_FIELD_BYTES, floor_char_boundary, truncate_utf8_capped,
};
use crate::redaction::{
    SensitiveKeyScope, is_sensitive_key_in_scope, might_contain_unredacted_secret,
    redact_sensitive_text,
};

/// Lookahead window beyond `MAX_FLIGHT_FIELD_BYTES` when pre-clamping oversized field values
/// so any secret crossing the `2,048` B boundary is fully scrubbed before truncation.
const FIELD_SCRUB_PREFIX_BYTES: usize = MAX_FLIGHT_FIELD_BYTES + 256;

/// `tracing_subscriber` layer feeding `DEBUG` and higher events into a [`FlightRecorder`].
#[derive(Clone, Debug)]
pub(crate) struct FlightRecorderLayer {
    recorder: FlightRecorder,
    #[cfg(test)]
    on_event_invocations: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl FlightRecorderLayer {
    /// Wraps a [`FlightRecorder`] as a tracing layer.
    #[must_use]
    pub(crate) fn new(recorder: FlightRecorder) -> Self {
        Self {
            recorder,
            #[cfg(test)]
            on_event_invocations: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(super) fn on_event_invocations(&self) -> usize {
        self.on_event_invocations
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

struct CappedFmtBuf {
    buf: String,
    limit: usize,
    truncated: bool,
}

impl CappedFmtBuf {
    fn new(limit: usize) -> Self {
        Self {
            buf: String::with_capacity(limit.min(256)),
            limit,
            truncated: false,
        }
    }
}

impl fmt::Write for CappedFmtBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.buf.len() >= self.limit {
            self.truncated = true;
            return Ok(());
        }
        let remaining = self.limit.saturating_sub(self.buf.len());
        if s.len() <= remaining {
            self.buf.push_str(s);
        } else {
            let end = floor_char_boundary(s, remaining);
            self.buf.push_str(s.get(..end).unwrap_or_default());
            self.truncated = true;
        }
        Ok(())
    }
}

#[derive(Default)]
struct FieldCollector {
    message: String,
    fields: BTreeMap<String, String>,
}

impl FieldCollector {
    fn insert_clean(&mut self, field: &Field, mut value: String) {
        truncate_utf8_capped(&mut value, MAX_FLIGHT_FIELD_BYTES);
        if field.name() == "message" {
            self.message = value;
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }

    fn record_display<T: fmt::Display>(&mut self, field: &Field, value: T, cap: usize) {
        if is_sensitive_key_in_scope(field.name(), SensitiveKeyScope::StructuredJsonKey) {
            self.fields
                .insert(field.name().to_owned(), "[REDACTED]".to_owned());
            return;
        }
        let mut buf = String::with_capacity(cap);
        let _ = write!(buf, "{value}");
        self.insert_clean(field, buf);
    }

    fn record_text(&mut self, field: &Field, raw: &str) {
        if is_sensitive_key_in_scope(field.name(), SensitiveKeyScope::StructuredJsonKey) {
            self.fields
                .insert(field.name().to_owned(), "[REDACTED]".to_owned());
            return;
        }
        let bounded = if raw.len() > FIELD_SCRUB_PREFIX_BYTES {
            raw.get(..floor_char_boundary(raw, FIELD_SCRUB_PREFIX_BYTES))
                .unwrap_or_default()
        } else {
            raw
        };
        let clean = if might_contain_unredacted_secret(bounded.as_bytes()) {
            redact_sensitive_text(bounded)
        } else {
            bounded.to_owned()
        };
        self.insert_clean(field, clean);
    }
}

impl Visit for FieldCollector {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_display(field, value, 24);
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_display(field, value, 24);
    }
    fn record_u128(&mut self, field: &Field, value: u128) {
        self.record_display(field, value, 40);
    }
    fn record_i128(&mut self, field: &Field, value: i128) {
        self.record_display(field, value, 40);
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_display(field, value, 5);
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_display(field, value, 24);
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_text(field, value);
    }
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_text(field, &value.to_string());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if is_sensitive_key_in_scope(field.name(), SensitiveKeyScope::StructuredJsonKey) {
            self.fields
                .insert(field.name().to_owned(), "[REDACTED]".to_owned());
            return;
        }
        let mut capped = CappedFmtBuf::new(FIELD_SCRUB_PREFIX_BYTES);
        let _ = write!(capped, "{value:?}");
        if capped.truncated && capped.buf.len() <= MAX_FLIGHT_FIELD_BYTES {
            capped.buf.push_str("...");
        }
        self.record_text(field, &capped.buf);
    }
}

/// Extension stored per span to capture structured span fields such as `trace_id` and `download_id`.
#[derive(Default)]
struct SpanFields(BTreeMap<String, String>);

impl<S> Layer<S> for FlightRecorderLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        *metadata.level() <= Level::DEBUG
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::DEBUG)
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        if let Some(span) = ctx.span(id) {
            let mut collector = FieldCollector::default();
            attrs.record(&mut collector);
            span.extensions_mut().insert(SpanFields(collector.fields));
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: Context<'_, S>,
    ) {
        if let Some(span) = ctx.span(id) {
            let mut collector = FieldCollector::default();
            values.record(&mut collector);
            let mut exts = span.extensions_mut();
            if let Some(existing) = exts.get_mut::<SpanFields>() {
                existing.0.extend(collector.fields);
            } else {
                exts.insert(SpanFields(collector.fields));
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > Level::DEBUG {
            return;
        }
        #[cfg(test)]
        self.on_event_invocations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        // Leaf-to-root walk: event fields > innermost child span > parent span > root span (`C1-028`).
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope {
                if let Some(ext) = span.extensions().get::<SpanFields>() {
                    for (k, v) in &ext.0 {
                        collector
                            .fields
                            .entry(k.clone())
                            .or_insert_with(|| v.clone());
                    }
                }
            }
        }

        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        self.recorder.record(FlightEvent {
            timestamp,
            level: meta.level().as_str().to_owned(),
            target: meta.target().to_owned(),
            message: collector.message,
            fields: collector.fields,
        });
    }
}
