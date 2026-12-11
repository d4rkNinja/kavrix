//! Shared read-only analytics over the encrypted vault's usage records.
//!
//! Every number is derived from persisted records (managed executions, usage
//! events, credential metadata, project environments). Nothing is sampled or
//! hardcoded. The only estimate is the explicitly labelled forecast, which is
//! always reported separately from recorded values. Secret field values never
//! reach an output: health checks only compare presence/absence and metadata.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::modules::activity::model::{
    ExecutionRecord, MAX_EXECUTION_RECORDS, MAX_USAGE_EVENTS, UsageEventRecord,
};
use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::{LegacyItem, StructuredVaultPayload};
use crate::modules::project::model::{EnvironmentValueSourceRecord, ProjectRecord};

/// Current wall-clock time in epoch milliseconds for a dashboard request.
pub(crate) fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
const MAX_RANGE_MS: i64 = 90 * DAY_MS;
const MAX_HOUR_BUCKETS: i64 = 7 * 24;
const EXPIRING_WINDOW_MS: i64 = 30 * DAY_MS;
const FORECAST_MIN_OBSERVED: u64 = 5;
const FORECAST_MIN_ELAPSED: f64 = 0.25;
const STALE_EXECUTION_MS: u64 = 3_600_000;
/// 80% two-sided normal quantile used by the forecast interval.
const Z80: f64 = 1.281_6;

/// Filters accepted by the shared dashboard queries. All fields are optional;
/// the service scopes the read to the authorized vault separately.
#[derive(Debug, Clone, Default)]
pub(crate) struct AnalyticsRequest {
    pub since: Option<String>,
    pub until: Option<String>,
    pub bucket: Option<String>,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub agent_id: Option<String>,
    /// Optional operational-outcome filter.
    pub outcome: Option<String>,
    pub forecast_metric: Option<String>,
    pub forecast_threshold: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnalyticsRange {
    pub since: String,
    pub until: String,
    pub bucket: String,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    since_ms: i64,
    until_ms: i64,
    bucket_ms: i64,
    bucket: &'static str,
}

impl Window {
    fn contains(&self, timestamp: &str) -> bool {
        parse_ms(timestamp).is_some_and(|ms| ms >= self.since_ms && ms <= self.until_ms)
    }

    fn bucket_index(&self, ms: i64) -> Option<usize> {
        (ms >= self.since_ms && ms <= self.until_ms)
            .then(|| usize::try_from((ms - self.since_ms) / self.bucket_ms).unwrap_or(0))
    }

    fn bucket_count(&self) -> usize {
        usize::try_from((self.until_ms - self.since_ms) / self.bucket_ms + 1).unwrap_or(1)
    }

    fn bucket_start_ms(&self, index: usize) -> i64 {
        self.since_ms
            + i64::try_from(index)
                .unwrap_or(0)
                .saturating_mul(self.bucket_ms)
    }

    fn bucket_start(&self, index: usize) -> String {
        format_ms(self.bucket_start_ms(index))
    }

    fn span_ms(&self) -> i64 {
        self.until_ms - self.since_ms
    }

    fn range(&self) -> AnalyticsRange {
        AnalyticsRange {
            since: format_ms(self.since_ms),
            until: format_ms(self.until_ms),
            bucket: self.bucket.to_owned(),
        }
    }
}

fn parse_ms(value: &str) -> Option<i64> {
    let parsed = OffsetDateTime::parse(value, &Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

fn format_ms(ms: i64) -> String {
    let nanos = i128::from(ms) * 1_000_000;
    match OffsetDateTime::from_unix_timestamp_nanos(nanos) {
        Ok(value) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            value.year(),
            u8::from(value.month()),
            value.day(),
            value.hour(),
            value.minute(),
            value.second(),
            value.millisecond(),
        ),
        Err(_) => String::new(),
    }
}

fn parse_required(value: &str) -> Result<i64, CredentialError> {
    parse_ms(value)
        .ok_or_else(|| CredentialError::Validation("analytics timestamp is invalid".into()))
}

fn resolve_window(request: &AnalyticsRequest, now_ms: i64) -> Result<Window, CredentialError> {
    let until_ms = match request.until.as_deref() {
        Some(value) => parse_required(value)?,
        None => now_ms,
    };
    let since_ms = match request.since.as_deref() {
        Some(value) => parse_required(value)?,
        None => until_ms.saturating_sub(7 * DAY_MS),
    };
    if since_ms >= until_ms {
        return Err(CredentialError::Validation(
            "analytics range must start before it ends".into(),
        ));
    }
    if until_ms - since_ms > MAX_RANGE_MS {
        return Err(CredentialError::Validation(
            "analytics range must be 90 days or less".into(),
        ));
    }
    let span = until_ms - since_ms;
    let bucket = match request.bucket.as_deref() {
        Some("hour") => {
            if span > MAX_HOUR_BUCKETS * HOUR_MS {
                return Err(CredentialError::Validation(
                    "hourly analytics is limited to 7 days".into(),
                ));
            }
            "hour"
        }
        Some("day") => "day",
        Some(other) if !other.is_empty() => {
            return Err(CredentialError::Validation(
                "analytics bucket must be hour or day".into(),
            ));
        }
        _ => {
            if span > 2 * DAY_MS {
                "day"
            } else {
                "hour"
            }
        }
    };
    Ok(Window {
        since_ms,
        until_ms,
        bucket_ms: if bucket == "hour" { HOUR_MS } else { DAY_MS },
        bucket,
    })
}

fn bucket_label(ms: i64, bucket: &str) -> String {
    let text = format_ms(ms);
    if bucket == "hour" {
        text.get(11..16).unwrap_or_default().to_owned()
    } else {
        text.get(5..10).unwrap_or_default().to_owned()
    }
}

fn day_key(ms: i64) -> String {
    format_ms(ms - ms.rem_euclid(DAY_MS))
        .get(0..10)
        .unwrap_or_default()
        .to_owned()
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnalyticsTotals {
    pub events: u64,
    pub executions: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub duration_ms: u64,
    pub references: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct RawTotals {
    events: u64,
    executions: u64,
    deliveries: u64,
    denied: u64,
    duration_ms: u64,
    references: u64,
}

impl RawTotals {
    fn add_assign(&mut self, other: Self) {
        self.events = self.events.saturating_add(other.events);
        self.executions = self.executions.saturating_add(other.executions);
        self.deliveries = self.deliveries.saturating_add(other.deliveries);
        self.denied = self.denied.saturating_add(other.denied);
        self.duration_ms = self.duration_ms.saturating_add(other.duration_ms);
        self.references = self.references.saturating_add(other.references);
    }

    fn output(self) -> AnalyticsTotals {
        AnalyticsTotals {
            events: self.events,
            executions: self.executions,
            deliveries: self.deliveries,
            denied: self.denied,
            duration_ms: self.duration_ms,
            references: self.references,
        }
    }
}

fn execution_totals(execution: &ExecutionRecord) -> RawTotals {
    RawTotals {
        events: 0,
        executions: 1,
        deliveries: u64::try_from(execution.delivered_variable_count).unwrap_or(0),
        denied: u64::from(execution.status == "denied"),
        duration_ms: execution.duration_ms.unwrap_or(0),
        references: u64::try_from(execution.credential_references.len()).unwrap_or(0),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SeriesBucket {
    pub start: String,
    pub label: String,
    pub events: u64,
    pub executions: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub duration_ms: u64,
    pub references: u64,
    /// Credential reveal events (including historical reveals) in this bucket.
    pub reveals: u64,
    /// Credential clipboard-copy events in this bucket.
    pub copies: u64,
}

impl SeriesBucket {
    fn metric(&self, metric: &str) -> u64 {
        match metric {
            "references" => self.references,
            "deliveries" => self.deliveries,
            "duration" => self.duration_ms,
            "denied" => self.denied,
            "reveals" => self.reveals,
            "copies" => self.copies,
            "all" => self.events.saturating_add(self.references),
            _ => self.executions,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnalyticsSeries {
    pub buckets: Vec<SeriesBucket>,
    pub totals: AnalyticsTotals,
    pub previous: Option<AnalyticsTotals>,
    pub average: f64,
    pub peak: u64,
    pub peak_start: Option<String>,
}

fn build_series(
    window: &Window,
    executions: &[&ExecutionRecord],
    events: &[&UsageEventRecord],
    metric: &str,
) -> AnalyticsSeries {
    let count = window.bucket_count();
    let mut buckets = (0..count)
        .map(|index| SeriesBucket {
            start: window.bucket_start(index),
            label: bucket_label(window.bucket_start_ms(index), window.bucket),
            events: 0,
            executions: 0,
            deliveries: 0,
            denied: 0,
            duration_ms: 0,
            references: 0,
            reveals: 0,
            copies: 0,
        })
        .collect::<Vec<_>>();
    let mut totals = RawTotals::default();
    for execution in executions {
        let Some(ms) = parse_ms(&execution.requested_at) else {
            continue;
        };
        let Some(index) = window.bucket_index(ms) else {
            continue;
        };
        let delta = execution_totals(execution);
        totals.add_assign(delta);
        let bucket = &mut buckets[index];
        bucket.executions = bucket.executions.saturating_add(delta.executions);
        bucket.deliveries = bucket.deliveries.saturating_add(delta.deliveries);
        bucket.denied = bucket.denied.saturating_add(delta.denied);
        bucket.duration_ms = bucket.duration_ms.saturating_add(delta.duration_ms);
        bucket.references = bucket.references.saturating_add(delta.references);
    }
    for event in events {
        let Some(ms) = parse_ms(&event.timestamp) else {
            continue;
        };
        let Some(index) = window.bucket_index(ms) else {
            continue;
        };
        buckets[index].events = buckets[index].events.saturating_add(1);
        totals.events = totals.events.saturating_add(1);
        match credential_event_operation(event) {
            Some("reveal" | "history-reveal") => {
                buckets[index].reveals = buckets[index].reveals.saturating_add(1);
            }
            Some("copy") => {
                buckets[index].copies = buckets[index].copies.saturating_add(1);
            }
            _ => {}
        }
    }
    let mut peak = 0;
    let mut peak_start = None;
    for bucket in &buckets {
        let value = bucket.metric(metric);
        if value > peak {
            peak = value;
            peak_start = Some(bucket.start.clone());
        }
    }
    let total_metric: u64 = buckets.iter().map(|bucket| bucket.metric(metric)).sum();
    let average = if count == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            total_metric as f64 / count as f64
        }
    };
    let previous = previous_totals(window, executions, events);
    AnalyticsSeries {
        buckets,
        totals: totals.output(),
        previous,
        average,
        peak,
        peak_start,
    }
}

fn previous_totals(
    window: &Window,
    executions: &[&ExecutionRecord],
    events: &[&UsageEventRecord],
) -> Option<AnalyticsTotals> {
    let span = window.span_ms();
    let start = window.since_ms - span;
    let end = window.since_ms - 1;
    let in_previous =
        |timestamp: &str| parse_ms(timestamp).is_some_and(|ms| ms >= start && ms <= end);
    let mut totals = RawTotals::default();
    let mut any = false;
    for execution in executions {
        if in_previous(&execution.requested_at) {
            totals.add_assign(execution_totals(execution));
            any = true;
        }
    }
    for event in events {
        if in_previous(&event.timestamp) {
            totals.events = totals.events.saturating_add(1);
            any = true;
        }
    }
    any.then(|| totals.output())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CategoryCount {
    pub id: String,
    pub label: String,
    pub count: u64,
}

fn category(id: &str, count: u64) -> CategoryCount {
    CategoryCount {
        id: id.to_owned(),
        label: operation_label(id).to_owned(),
        count,
    }
}

fn operation_label(id: &str) -> &'static str {
    match id {
        "injection" => "Injection",
        "reveal" => "Reveal",
        "copy" => "Clipboard copy",
        "history-reveal" => "Historical reveal",
        "reference-resolution" => "Reference resolution",
        "denied" => "Denied",
        "created" => "Created",
        "updated" => "Updated",
        _ => "Other",
    }
}

fn credential_event_operation(event: &UsageEventRecord) -> Option<&'static str> {
    event.credential_id.as_ref()?;
    if event.status == "denied" {
        return Some("denied");
    }
    let event_type = event.event_type.as_str();
    if event_type.contains("history-reveal") {
        return Some("history-reveal");
    }
    if event_type.contains("reveal") {
        return Some("reveal");
    }
    if event_type.contains("copy") {
        return Some("copy");
    }
    if event_type.contains("inject") || event_type.contains("reference") {
        return Some("injection");
    }
    None
}

fn credential_name(items: &BTreeMap<String, String>, id: &str) -> Option<String> {
    items.get(id).cloned()
}

fn value_is_empty(value: &serde_json::Value) -> bool {
    value.is_null()
        || value.as_str().is_some_and(|text| text.trim().is_empty())
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn all_time_references(payload: &StructuredVaultPayload, credential_id: &str) -> u64 {
    payload
        .executions
        .iter()
        .map(|execution| {
            u64::try_from(
                execution
                    .credential_references
                    .iter()
                    .filter(|reference| reference.credential_id == credential_id)
                    .count(),
            )
            .unwrap_or(0)
        })
        .sum()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialsOverview {
    pub total_credentials: u64,
    pub recorded_references: u64,
    pub credentials_referenced: u64,
    pub denied_executions: u64,
    pub attention: u64,
    pub project_referenced: u64,
    pub last_recorded_at: Option<String>,
    /// Active secure notes in this vault. Notes are organizational records;
    /// this count is vault-wide and is not window-scoped.
    pub total_secure_notes: u64,
    /// Active credentials with no recorded reference in any retained
    /// execution. This is a coverage statement, never a "never used" claim.
    pub no_recorded_usage: u64,
    /// Active credentials whose expiry is past or within 30 days.
    pub expiring_soon: u64,
    /// Active credentials past the rotation interval from the last recorded
    /// rotation (or creation when no rotation was recorded).
    pub rotation_overdue: u64,
    /// Denied execution records in the window. Reveal-policy and
    /// confirmation refusals are recorded after validated project/environment selection; earlier validation failures are not.
    pub recorded_denied_attempts: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialUsageRow {
    pub credential_id: String,
    pub name: String,
    pub template_id: String,
    pub references: u64,
    pub projects: u64,
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HealthFinding {
    pub credential_id: String,
    pub name: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HeatmapCell {
    pub date: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityHeatmap {
    pub cells: Vec<HeatmapCell>,
    pub max: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialActivityRow {
    pub timestamp: String,
    pub credential_id: Option<String>,
    pub credential_name: Option<String>,
    pub operation: String,
    pub source: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RetentionSummary {
    pub retained_events: u64,
    pub max_events: u64,
    pub retained_executions: u64,
    pub max_executions: u64,
}

/// One enabled distribution dimension, reported with its unit so shares are
/// never summed across different bases. `total` is the full base size (before
/// any cap); `truncated` reports that rows were omitted after sorting.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DistributionRow {
    pub id: String,
    pub label: String,
    pub count: u64,
    pub total: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DistributionGroup {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub rows: Vec<DistributionRow>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // Independent coverage facts reported verbatim.
pub(crate) struct CoverageSummary {
    pub retained_events: u64,
    pub max_events: u64,
    pub retained_executions: u64,
    pub max_executions: u64,
    pub earliest_event_at: Option<String>,
    pub earliest_execution_at: Option<String>,
    pub executions_at_cap: bool,
    pub events_at_cap: bool,
    pub window_start_covered: bool,
    pub window_end_covered: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SourceCount {
    pub id: String,
    pub label: String,
    pub executions: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub references: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OutcomeBucket {
    pub start: String,
    pub label: String,
    pub completed: u64,
    pub failed: u64,
    pub denied: u64,
    pub cancelled: u64,
    pub timed_out: u64,
    pub interrupted: u64,
    pub terminated: u64,
    pub active: u64,
    pub other: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OutcomeSeries {
    pub buckets: Vec<OutcomeBucket>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LifecycleBucket {
    pub start: String,
    pub label: String,
    pub created: u64,
    pub updated: u64,
    pub deleted: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LifecycleSeries {
    pub buckets: Vec<LifecycleBucket>,
    pub include_deleted_history: bool,
    pub snapshot_bounded: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExpiryBuckets {
    pub expired: u64,
    pub within_7_days: u64,
    pub within_30_days: u64,
    pub within_90_days: u64,
    pub later: u64,
    pub no_expiry: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RotationSummary {
    pub overdue: u64,
    pub due_soon: u64,
    pub current: u64,
    pub no_interval: u64,
    pub total: u64,
    pub interval_based: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FailureClassRow {
    pub id: String,
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialDependencyEdge {
    pub credential_id: String,
    pub credential_name: String,
    pub project_id: String,
    pub project_name: String,
    pub references: u64,
    pub executions: u64,
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectConfigSummary {
    pub project_id: String,
    pub name: String,
    pub icon: Option<String>,
    pub environments: u64,
    pub configured_variables: u64,
    pub direct_values: u64,
    pub credential_references: u64,
    pub unresolved_references: u64,
    pub resolved_references: u64,
    pub linked_credentials: u64,
    pub recorded_executions: u64,
    pub last_recorded_at: Option<String>,
    pub findings: u64,
}

/// Recorded denial counts per scope; only `denied` execution records count.
/// Validation failures before a durable execution context exists still cannot
/// be attributed or counted.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyDenialGroup {
    pub id: String,
    pub label: String,
    pub denied: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialsDashboard {
    pub generated_at: String,
    pub range: AnalyticsRange,
    pub overview: CredentialsOverview,
    pub series: AnalyticsSeries,
    pub distribution: Vec<CategoryCount>,
    pub ranking: Vec<CredentialUsageRow>,
    pub health: Vec<HealthFinding>,
    pub heatmap: ActivityHeatmap,
    pub recent: Vec<CredentialActivityRow>,
    pub retention: RetentionSummary,
    pub coverage: CoverageSummary,
    /// Enabled distribution dimensions with per-dimension totals and units.
    pub distributions: Vec<DistributionGroup>,
    /// Window activity by recorded execution source, plus an explicit
    /// unattributed bucket. Never inferred from process names.
    pub sources: Vec<SourceCount>,
    /// Credential create/update/delete events per bucket. Updates are
    /// snapshot-bounded; creates and deletes are complete for retained items.
    pub lifecycle: LifecycleSeries,
    pub expiry: ExpiryBuckets,
    pub rotation: RotationSummary,
    /// Distinct-credential counts per mutually exclusive health category.
    pub health_distribution: Vec<CategoryCount>,
    /// Distinct credentials that appear in the most-accessed ranking.
    pub top_credential_ids: Vec<String>,
}

const DISTRIBUTION_ROW_CAP: usize = 24;
const SEVEN_DAYS_MS: i64 = 7 * DAY_MS;

fn retention_summary(payload: &StructuredVaultPayload) -> RetentionSummary {
    RetentionSummary {
        retained_events: u64::try_from(payload.usage_events.len()).unwrap_or(0),
        max_events: u64::try_from(MAX_USAGE_EVENTS).unwrap_or(0),
        retained_executions: u64::try_from(payload.executions.len()).unwrap_or(0),
        max_executions: u64::try_from(MAX_EXECUTION_RECORDS).unwrap_or(0),
    }
}

fn coverage_summary(payload: &StructuredVaultPayload, window: &Window) -> CoverageSummary {
    let retained = retention_summary(payload);
    let earliest_event_at = payload
        .usage_events
        .iter()
        .map(|event| event.timestamp.clone())
        .min();
    let earliest_execution_at = payload
        .executions
        .iter()
        .map(|execution| execution.requested_at.clone())
        .min();
    let executions_at_cap = retained.retained_executions >= retained.max_executions;
    let events_at_cap = retained.retained_events >= retained.max_events;
    // Retention drops only on count overflow, so a vault below its cap loses
    // nothing: the full window is covered even when its first record is
    // newer than the window start (the vault simply has no older activity).
    // At the cap, records may have been dropped, so coverage holds only when
    // the earliest retained record still reaches the window start.
    let reaches_window_start = |earliest: &Option<String>| {
        earliest
            .as_deref()
            .is_none_or(|value| parse_ms(value).is_some_and(|ms| ms <= window.since_ms))
    };
    let window_start_covered = !executions_at_cap || reaches_window_start(&earliest_execution_at);
    let window_end_covered = !events_at_cap || reaches_window_start(&earliest_event_at);
    CoverageSummary {
        retained_events: retained.retained_events,
        max_events: retained.max_events,
        retained_executions: retained.retained_executions,
        max_executions: retained.max_executions,
        earliest_event_at,
        earliest_execution_at,
        executions_at_cap,
        events_at_cap,
        window_start_covered,
        window_end_covered,
    }
}

fn source_label(id: &str) -> String {
    match id {
        "cli" => "CLI".to_owned(),
        "desktop" => "Desktop".to_owned(),
        "tui" => "TUI".to_owned(),
        "agent" => "Agent".to_owned(),
        "unattributed" => "Unattributed".to_owned(),
        other => other.to_owned(),
    }
}

fn source_counts(executions: &[&ExecutionRecord]) -> Vec<SourceCount> {
    let mut counts: BTreeMap<String, SourceCount> = BTreeMap::new();
    for execution in executions {
        let id = if execution.request_source.trim().is_empty() {
            "unattributed".to_owned()
        } else {
            execution.request_source.clone()
        };
        let row = counts.entry(id.clone()).or_insert(SourceCount {
            id: id.clone(),
            label: source_label(&id),
            executions: 0,
            deliveries: 0,
            denied: 0,
            references: 0,
        });
        row.executions = row.executions.saturating_add(1);
        row.deliveries = row
            .deliveries
            .saturating_add(u64::try_from(execution.delivered_variable_count).unwrap_or(0));
        if execution.status == "denied" {
            row.denied = row.denied.saturating_add(1);
        }
        row.references = row
            .references
            .saturating_add(u64::try_from(execution.credential_references.len()).unwrap_or(0));
    }
    counts.into_values().collect()
}

fn distribution_rows(
    counts: BTreeMap<String, u64>,
    total: u64,
    label: impl Fn(&str) -> String,
) -> (Vec<DistributionRow>, bool) {
    let mut rows: Vec<(String, u64)> = counts.into_iter().collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    let truncated = rows.len() > DISTRIBUTION_ROW_CAP;
    let rows = rows
        .into_iter()
        .take(DISTRIBUTION_ROW_CAP)
        .map(|(id, count)| DistributionRow {
            label: label(&id),
            total,
            truncated,
            id,
            count,
        })
        .collect();
    (rows, truncated)
}

fn distribution_group(
    id: &str,
    label: &str,
    unit: &str,
    counts: BTreeMap<String, u64>,
    total: u64,
    labels: &BTreeMap<String, String>,
) -> Option<DistributionGroup> {
    if total == 0 {
        return None;
    }
    let (rows, truncated) = distribution_rows(counts, total, |value| {
        labels
            .get(value)
            .cloned()
            .unwrap_or_else(|| value.to_owned())
    });
    Some(DistributionGroup {
        id: id.to_owned(),
        label: label.to_owned(),
        unit: unit.to_owned(),
        rows,
        truncated,
    })
}

fn field_type_label(id: &str) -> String {
    match id {
        "text" => "Text".to_owned(),
        "secret" => "Secret".to_owned(),
        "username" => "Username".to_owned(),
        "password" => "Password".to_owned(),
        "api-key" => "API key".to_owned(),
        "access-token" => "Access token".to_owned(),
        "url" => "URL".to_owned(),
        "connection-string" => "Connection string".to_owned(),
        "email" => "Email".to_owned(),
        "number" => "Number".to_owned(),
        "boolean" => "Boolean".to_owned(),
        "date" => "Date".to_owned(),
        "multiline" => "Multiline text".to_owned(),
        "json" => "JSON".to_owned(),
        "private-key" => "Private key".to_owned(),
        "public-key" => "Public key".to_owned(),
        "certificate" => "Certificate".to_owned(),
        "totp-secret" => "TOTP secret".to_owned(),
        "recovery-code-list" => "Recovery codes".to_owned(),
        "environment-map" => "Environment map".to_owned(),
        other => other.to_owned(),
    }
}

fn field_type_distribution(payload: &StructuredVaultPayload) -> Option<DistributionGroup> {
    let template_fields: BTreeMap<String, usize> = payload
        .groups
        .iter()
        .map(|group| (group.template.id.clone(), group.template.fields.len()))
        .collect();
    let mut field_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut field_total: u64 = 0;
    for item in active_items(payload) {
        let template_count = template_fields.get(&item.template_id).copied().unwrap_or(0);
        field_total = field_total.saturating_add(u64::try_from(template_count).unwrap_or(0));
        field_total =
            field_total.saturating_add(u64::try_from(item.item_fields.len()).unwrap_or(0));
        if let Some(template) = payload
            .groups
            .iter()
            .find(|group| group.template.id == item.template_id)
        {
            for field in &template.template.fields {
                *field_counts.entry(field.field_type.clone()).or_insert(0) += 1;
            }
        }
        for field in &item.item_fields {
            *field_counts.entry(field.field_type.clone()).or_insert(0) += 1;
        }
    }
    if field_total == 0 {
        return None;
    }
    let (rows, truncated) = distribution_rows(field_counts, field_total, field_type_label);
    Some(DistributionGroup {
        id: "field-types".into(),
        label: "Field types".into(),
        unit: "fields".into(),
        rows,
        truncated,
    })
}

fn credentials_distributions(payload: &StructuredVaultPayload) -> Vec<DistributionGroup> {
    let mut groups = Vec::new();
    if let Some(group) = field_type_distribution(payload) {
        groups.push(group);
    }
    let folder_names: BTreeMap<String, String> = payload
        .folders
        .iter()
        .map(|folder| (folder.id.clone(), folder.name.clone()))
        .collect();
    let mut folder_counts: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for item in active_items(payload) {
        let (id, label) = match item.folder_id.as_deref() {
            Some(folder_id) => (
                folder_id.to_owned(),
                folder_names
                    .get(folder_id)
                    .cloned()
                    .unwrap_or_else(|| "Unknown folder".into()),
            ),
            None => ("unfiled".to_owned(), "Unfiled".to_owned()),
        };
        let entry = folder_counts.entry(id).or_insert((label, 0));
        entry.1 = entry.1.saturating_add(1);
    }
    let folder_total: u64 = folder_counts.values().map(|(_, count)| *count).sum();
    if folder_total > 0 {
        let labels: BTreeMap<String, String> = folder_counts
            .iter()
            .map(|(id, (label, _))| (id.clone(), label.clone()))
            .collect();
        let counts: BTreeMap<String, u64> = folder_counts
            .into_iter()
            .map(|(id, (_, count))| (id, count))
            .collect();
        if let Some(group) = distribution_group(
            "folders",
            "Folders",
            "credentials",
            counts,
            folder_total,
            &labels,
        ) {
            groups.push(group);
        }
    }
    let tag_names: BTreeMap<String, String> = payload
        .tag_definitions
        .iter()
        .map(|tag| (tag.id.clone(), tag.name.clone()))
        .collect();
    let tag_labels: BTreeMap<String, String> = tag_names.clone();
    let mut tag_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut tag_total: u64 = 0;
    for item in active_items(payload) {
        for tag_id in &item.tag_ids {
            *tag_counts.entry(tag_id.clone()).or_insert(0) += 1;
            tag_total = tag_total.saturating_add(1);
        }
    }
    if tag_total > 0
        && let Some(group) = distribution_group(
            "tags",
            "Tags",
            "associations",
            tag_counts,
            tag_total,
            &tag_labels,
        )
    {
        groups.push(group);
    }
    groups
}

fn lifecycle_series(payload: &StructuredVaultPayload, window: &Window) -> LifecycleSeries {
    let count = window.bucket_count();
    let mut buckets: Vec<LifecycleBucket> = (0..count)
        .map(|index| LifecycleBucket {
            start: window.bucket_start(index),
            label: bucket_label(window.bucket_start_ms(index), window.bucket),
            created: 0,
            updated: 0,
            deleted: 0,
        })
        .collect();
    let bump =
        |buckets: &mut [LifecycleBucket], ms: Option<i64>, field: fn(&mut LifecycleBucket)| {
            if let Some(ms) = ms
                && let Some(index) = window.bucket_index(ms)
                && let Some(bucket) = buckets.get_mut(index)
            {
                field(bucket);
            }
        };
    for item in &payload.items {
        bump(&mut buckets, parse_ms(&item.created_at), |bucket| {
            bucket.created = bucket.created.saturating_add(1);
        });
        if let Some(deleted_at) = item.deleted_at.as_deref() {
            bump(&mut buckets, parse_ms(deleted_at), |bucket| {
                bucket.deleted = bucket.deleted.saturating_add(1);
            });
        }
    }
    let include_deleted_history = true;
    let snapshot_bounded = true;
    if let Some(snapshots) = payload.snapshots.as_ref() {
        for snapshot in snapshots {
            let Some(object) = snapshot.as_object() else {
                continue;
            };
            if object.contains_key("item") {
                let Some(created_at) = object
                    .get("createdAt")
                    .and_then(serde_json::Value::as_str)
                    .and_then(parse_ms)
                else {
                    continue;
                };
                bump(&mut buckets, Some(created_at), |bucket| {
                    bucket.updated = bucket.updated.saturating_add(1);
                });
            }
        }
    }
    LifecycleSeries {
        buckets,
        include_deleted_history,
        snapshot_bounded,
    }
}

fn expiry_buckets(payload: &StructuredVaultPayload, now_ms: i64) -> ExpiryBuckets {
    let mut buckets = ExpiryBuckets {
        expired: 0,
        within_7_days: 0,
        within_30_days: 0,
        within_90_days: 0,
        later: 0,
        no_expiry: 0,
        total: 0,
    };
    for item in active_items(payload) {
        buckets.total = buckets.total.saturating_add(1);
        let Some(expires_at) = item.expires_at.as_deref().and_then(parse_ms) else {
            buckets.no_expiry = buckets.no_expiry.saturating_add(1);
            continue;
        };
        if expires_at < now_ms {
            buckets.expired = buckets.expired.saturating_add(1);
        } else if expires_at - now_ms <= SEVEN_DAYS_MS {
            buckets.within_7_days = buckets.within_7_days.saturating_add(1);
        } else if expires_at - now_ms <= EXPIRING_WINDOW_MS {
            buckets.within_30_days = buckets.within_30_days.saturating_add(1);
        } else if expires_at - now_ms <= 90 * DAY_MS {
            buckets.within_90_days = buckets.within_90_days.saturating_add(1);
        } else {
            buckets.later = buckets.later.saturating_add(1);
        }
    }
    buckets
}

fn rotation_summary(payload: &StructuredVaultPayload, now_ms: i64) -> RotationSummary {
    let mut summary = RotationSummary {
        overdue: 0,
        due_soon: 0,
        current: 0,
        no_interval: 0,
        total: 0,
        interval_based: false,
    };
    for item in active_items(payload) {
        summary.total = summary.total.saturating_add(1);
        let Some(days) = item.rotation_interval_days else {
            summary.no_interval = summary.no_interval.saturating_add(1);
            continue;
        };
        let base = item
            .last_rotated_at
            .as_deref()
            .or(Some(item.created_at.as_str()))
            .and_then(parse_ms);
        let Some(base) = base else {
            summary.no_interval = summary.no_interval.saturating_add(1);
            continue;
        };
        if item.last_rotated_at.is_some() {
            summary.interval_based = true;
        }
        let due = base + i64::from(days) * DAY_MS;
        if due <= now_ms {
            summary.overdue = summary.overdue.saturating_add(1);
        } else if due - now_ms <= EXPIRING_WINDOW_MS {
            summary.due_soon = summary.due_soon.saturating_add(1);
        } else {
            summary.current = summary.current.saturating_add(1);
        }
    }
    summary
}

fn outcome_series(window: &Window, executions: &[&ExecutionRecord]) -> OutcomeSeries {
    let count = window.bucket_count();
    let mut buckets: Vec<OutcomeBucket> = (0..count)
        .map(|index| OutcomeBucket {
            start: window.bucket_start(index),
            label: bucket_label(window.bucket_start_ms(index), window.bucket),
            completed: 0,
            failed: 0,
            denied: 0,
            cancelled: 0,
            timed_out: 0,
            interrupted: 0,
            terminated: 0,
            active: 0,
            other: 0,
        })
        .collect();
    for execution in executions {
        let Some(ms) = parse_ms(&execution.requested_at) else {
            continue;
        };
        let Some(index) = window.bucket_index(ms) else {
            continue;
        };
        let Some(bucket) = buckets.get_mut(index) else {
            continue;
        };
        match execution_outcome(execution).0 {
            "completed" => bucket.completed = bucket.completed.saturating_add(1),
            "failed" => bucket.failed = bucket.failed.saturating_add(1),
            "denied" => bucket.denied = bucket.denied.saturating_add(1),
            "cancelled" => bucket.cancelled = bucket.cancelled.saturating_add(1),
            "timed-out" => bucket.timed_out = bucket.timed_out.saturating_add(1),
            "interrupted" => bucket.interrupted = bucket.interrupted.saturating_add(1),
            "terminated" => bucket.terminated = bucket.terminated.saturating_add(1),
            "active" => bucket.active = bucket.active.saturating_add(1),
            _ => bucket.other = bucket.other.saturating_add(1),
        }
    }
    OutcomeSeries { buckets }
}

/// Operational outcome used by project analytics. The lifecycle status
/// `completed` means the child exited; it is a successful outcome only when
/// the engine recorded exit code zero and no failure classification.
fn execution_outcome(execution: &ExecutionRecord) -> (&'static str, &'static str) {
    if execution.status == "completed" {
        return if execution_is_success(execution) {
            ("completed", "Successful")
        } else {
            ("failed", "Failed")
        };
    }
    outcome(&execution.status)
}

fn execution_is_success(execution: &ExecutionRecord) -> bool {
    execution.status == "completed"
        && execution.exit_code == Some(0)
        && execution.failure_classification.is_none()
}

#[derive(Default)]
struct EdgeAccum {
    references: u64,
    executions: u64,
    last: Option<String>,
}

fn execution_is_finished(execution: &ExecutionRecord) -> bool {
    matches!(
        execution.status.as_str(),
        "completed"
            | "failed"
            | "denied"
            | "cancelled"
            | "timed-out"
            | "interrupted"
            | "terminated"
    )
}

fn active_items(payload: &StructuredVaultPayload) -> impl Iterator<Item = &LegacyItem> {
    payload
        .items
        .iter()
        .filter(|item| item.deleted_at.is_none() && item.archived_at.is_none())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn credentials_dashboard(
    payload: &StructuredVaultPayload,
    request: &AnalyticsRequest,
    now_ms: i64,
) -> Result<CredentialsDashboard, CredentialError> {
    let window = resolve_window(request, now_ms)?;
    let executions = payload
        .executions
        .iter()
        .filter(|execution| {
            window.contains(&execution.requested_at)
                && execution_matches_filters(execution, request)
        })
        .collect::<Vec<_>>();
    let events = payload
        .usage_events
        .iter()
        .filter(|event| window.contains(&event.timestamp))
        .collect::<Vec<_>>();
    let series = build_series(&window, &executions, &events, "references");
    let names = active_items(payload)
        .map(|item| (item.id.clone(), item.title.clone()))
        .collect::<BTreeMap<_, _>>();

    // Per-credential recorded references, last timestamp, and distinct
    // projects that either executed it or bind it as an environment source.
    let mut per_credential: BTreeMap<String, (u64, Option<String>, BTreeSet<String>)> =
        BTreeMap::new();
    for execution in &executions {
        for reference in &execution.credential_references {
            let entry = per_credential
                .entry(reference.credential_id.clone())
                .or_default();
            entry.0 = entry.0.saturating_add(1);
            entry.1 = max_timestamp(entry.1.take(), Some(execution.requested_at.clone()));
            entry.2.insert(execution.project_id.clone());
        }
    }
    let mut project_referenced = BTreeSet::new();
    for project in &payload.projects {
        if request
            .project_id
            .as_deref()
            .is_some_and(|id| id != project.id)
        {
            continue;
        }
        for environment in &project.environments {
            for variable in &environment.variables {
                if let EnvironmentValueSourceRecord::CredentialReference { credential_id, .. } =
                    &variable.source
                {
                    project_referenced.insert(credential_id.clone());
                    per_credential
                        .entry(credential_id.clone())
                        .or_default()
                        .2
                        .insert(project.id.clone());
                }
            }
        }
    }

    let mut distribution: BTreeMap<&'static str, u64> = BTreeMap::new();
    for execution in &executions {
        if execution.status == "denied" {
            *distribution.entry("denied").or_insert(0) += 1;
        }
    }
    if series.totals.references > 0 {
        distribution.insert("injection", series.totals.references);
    }
    for event in &events {
        if let Some(operation) = credential_event_operation(event) {
            *distribution.entry(operation).or_insert(0) += 1;
            let credential_id = event.credential_id.clone().unwrap_or_default();
            let entry = per_credential.entry(credential_id).or_default();
            entry.1 = max_timestamp(entry.1.take(), Some(event.timestamp.clone()));
        }
    }

    let mut ranking = per_credential
        .iter()
        .filter(|(_, (references, _, _))| *references > 0)
        .map(|(id, (references, last, projects))| CredentialUsageRow {
            credential_id: id.clone(),
            name: credential_name(&names, id).unwrap_or_else(|| "Deleted credential".into()),
            template_id: active_items(payload)
                .find(|item| &item.id == id)
                .map_or_else(|| "unknown".into(), |item| item.template_id.clone()),
            references: *references,
            projects: u64::try_from(projects.len()).unwrap_or(0),
            last_recorded_at: last.clone(),
        })
        .collect::<Vec<_>>();
    ranking.sort_by(|left, right| {
        right
            .references
            .cmp(&left.references)
            .then(left.name.cmp(&right.name))
    });
    ranking.truncate(20);

    let health = credential_health(payload, &per_credential, now_ms);
    let attention = health
        .iter()
        .filter(|finding| {
            matches!(
                finding.kind.as_str(),
                "expired"
                    | "expiring"
                    | "rotation-due"
                    | "rotation-due-soon"
                    | "missing-required-field"
            )
        })
        .map(|finding| finding.credential_id.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    let heatmap = credential_heatmap(&window, &executions, &events);
    let recent = credential_recent(payload, &window, &executions, &events, &names);
    let last_recorded_at = per_credential
        .values()
        .filter_map(|(_, last, _)| last.clone())
        .max();

    let total_secure_notes = u64::try_from(
        payload
            .secure_notes
            .iter()
            .filter(|note| note.archived_at.is_none())
            .count(),
    )
    .unwrap_or(0);
    let referenced_ids: BTreeSet<&str> = payload
        .executions
        .iter()
        .flat_map(|execution| &execution.credential_references)
        .map(|reference| reference.credential_id.as_str())
        .collect();
    let no_recorded_usage = u64::try_from(
        active_items(payload)
            .filter(|item| !referenced_ids.contains(item.id.as_str()))
            .count(),
    )
    .unwrap_or(0);
    let expiry = expiry_buckets(payload, now_ms);
    let rotation = rotation_summary(payload, now_ms);
    let expiring_soon = expiry
        .expired
        .saturating_add(expiry.within_7_days)
        .saturating_add(expiry.within_30_days);
    let mut health_category_sets: BTreeMap<&'static str, BTreeSet<&str>> = BTreeMap::new();
    for finding in &health {
        let category: Option<&'static str> = match finding.kind.as_str() {
            "expired" => Some("expired"),
            "expiring" => Some("expiring"),
            "rotation-due" => Some("rotation-due"),
            "rotation-due-soon" => Some("rotation-due-soon"),
            "missing-required-field" => Some("missing-required-field"),
            _ => None,
        };
        if let Some(category) = category {
            health_category_sets
                .entry(category)
                .or_default()
                .insert(finding.credential_id.as_str());
        }
    }
    let health_distribution: Vec<CategoryCount> = health_category_sets
        .into_iter()
        .map(|(id, ids)| category(id, u64::try_from(ids.len()).unwrap_or(0)))
        .collect();
    let top_credential_ids = ranking
        .iter()
        .map(|row| row.credential_id.clone())
        .collect();
    let coverage = coverage_summary(payload, &window);
    let distributions = credentials_distributions(payload);
    let sources = source_counts(&executions);
    let lifecycle = lifecycle_series(payload, &window);

    Ok(CredentialsDashboard {
        generated_at: format_ms(now_ms),
        range: window.range(),
        overview: CredentialsOverview {
            total_credentials: u64::try_from(active_items(payload).count()).unwrap_or(0),
            recorded_references: series.totals.references,
            credentials_referenced: u64::try_from(
                per_credential
                    .values()
                    .filter(|(references, _, _)| *references > 0)
                    .count(),
            )
            .unwrap_or(0),
            denied_executions: series.totals.denied,
            attention: u64::try_from(attention).unwrap_or(0),
            project_referenced: u64::try_from(project_referenced.len()).unwrap_or(0),
            last_recorded_at,
            total_secure_notes,
            no_recorded_usage,
            expiring_soon,
            rotation_overdue: rotation.overdue,
            recorded_denied_attempts: series.totals.denied,
        },
        series,
        distribution: distribution
            .into_iter()
            .map(|(id, count)| category(id, count))
            .collect(),
        ranking,
        health,
        heatmap,
        recent,
        retention: retention_summary(payload),
        coverage,
        distributions,
        sources,
        lifecycle,
        expiry,
        rotation,
        health_distribution,
        top_credential_ids,
    })
}

fn max_timestamp(current: Option<String>, candidate: Option<String>) -> Option<String> {
    match (current, candidate) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (None, right) => right,
        (left, None) => left,
    }
}

fn credential_health(
    payload: &StructuredVaultPayload,
    per_credential: &BTreeMap<String, (u64, Option<String>, BTreeSet<String>)>,
    now_ms: i64,
) -> Vec<HealthFinding> {
    let mut findings = Vec::new();
    for item in active_items(payload) {
        let name = item.title.clone();
        let mut push = |kind: &str, detail: String| {
            findings.push(HealthFinding {
                credential_id: item.id.clone(),
                name: name.clone(),
                kind: kind.to_owned(),
                detail,
            });
        };
        if let Some(expires) = item.expires_at.as_deref().and_then(parse_ms) {
            if expires < now_ms {
                push("expired", format!("Expired {}.", format_ms(expires)));
            } else if expires - now_ms <= EXPIRING_WINDOW_MS {
                push("expiring", format!("Expires {}.", format_ms(expires)));
            }
        }
        if let Some(days) = item.rotation_interval_days {
            let base = item
                .last_rotated_at
                .as_deref()
                .or(Some(item.created_at.as_str()))
                .and_then(parse_ms);
            if let Some(base) = base {
                let due = base + i64::from(days) * DAY_MS;
                if due <= now_ms {
                    push(
                        "rotation-due",
                        format!("Rotation was due {}.", format_ms(due)),
                    );
                } else if due - now_ms <= EXPIRING_WINDOW_MS {
                    push(
                        "rotation-due-soon",
                        format!(
                            "Rotation is due {} ({} day interval).",
                            format_ms(due),
                            days
                        ),
                    );
                }
            }
        }
        let present = item
            .item_values
            .iter()
            .chain(item.template_values.iter())
            .filter(|value| !value_is_empty(&value.value))
            .map(|value| value.stable_key.as_str())
            .collect::<BTreeSet<_>>();
        for definition in &item.item_fields {
            if definition.required && !present.contains(definition.stable_key.as_str()) {
                push(
                    "missing-required-field",
                    format!("Required field '{}' has no value.", definition.label),
                );
            }
        }
        let references = per_credential.get(&item.id).map_or(0, |entry| entry.0);
        if references == 0 {
            let ever = all_time_references(payload, &item.id);
            if ever == 0 {
                push(
                    "never-referenced",
                    "Never referenced by a recorded execution.".into(),
                );
            } else {
                push(
                    "unused-in-period",
                    format!(
                        "No recorded execution referenced it in this period ({ever} all time)."
                    ),
                );
            }
        }
    }
    findings
}

/// Daily execution counts for the projects calendar. The service owns this
/// aggregation so every interface uses the same UTC day boundaries.
fn execution_heatmap_weighted(
    window: &Window,
    executions: &[&ExecutionRecord],
    weight: impl Fn(&ExecutionRecord) -> u64,
) -> ActivityHeatmap {
    let start = window.since_ms - window.since_ms.rem_euclid(DAY_MS);
    let end = window.until_ms - window.until_ms.rem_euclid(DAY_MS);
    let count = usize::try_from((end - start) / DAY_MS + 1).unwrap_or(1);
    let mut cells = (0..count)
        .map(|index| HeatmapCell {
            date: day_key(start + i64::try_from(index).unwrap_or(0) * DAY_MS),
            count: 0,
        })
        .collect::<Vec<_>>();
    for execution in executions {
        let amount = weight(execution);
        if amount == 0 {
            continue;
        }
        if let Some(ms) = parse_ms(&execution.requested_at) {
            let offset = (ms - start) / DAY_MS;
            if let Ok(index) = usize::try_from(offset)
                && let Some(cell) = cells.get_mut(index)
            {
                cell.count = cell.count.saturating_add(amount);
            }
        }
    }
    let max = cells.iter().map(|cell| cell.count).max().unwrap_or(0);
    ActivityHeatmap { cells, max }
}

fn execution_heatmap(window: &Window, executions: &[&ExecutionRecord]) -> ActivityHeatmap {
    let start = window.since_ms - window.since_ms.rem_euclid(DAY_MS);
    let end = window.until_ms - window.until_ms.rem_euclid(DAY_MS);
    let count = usize::try_from((end - start) / DAY_MS + 1).unwrap_or(1);
    let mut cells = (0..count)
        .map(|index| HeatmapCell {
            date: day_key(start + i64::try_from(index).unwrap_or(0) * DAY_MS),
            count: 0,
        })
        .collect::<Vec<_>>();
    for execution in executions {
        if let Some(ms) = parse_ms(&execution.requested_at) {
            let offset = (ms - start) / DAY_MS;
            if let Ok(index) = usize::try_from(offset)
                && let Some(cell) = cells.get_mut(index)
            {
                cell.count = cell.count.saturating_add(1);
            }
        }
    }
    let max = cells.iter().map(|cell| cell.count).max().unwrap_or(0);
    ActivityHeatmap { cells, max }
}

fn credential_heatmap(
    window: &Window,
    executions: &[&ExecutionRecord],
    events: &[&UsageEventRecord],
) -> ActivityHeatmap {
    let start = window.since_ms - window.since_ms.rem_euclid(DAY_MS);
    let end = window.until_ms - window.until_ms.rem_euclid(DAY_MS);
    let count = usize::try_from((end - start) / DAY_MS + 1).unwrap_or(1);
    let mut cells = (0..count)
        .map(|index| HeatmapCell {
            date: day_key(start + i64::try_from(index).unwrap_or(0) * DAY_MS),
            count: 0,
        })
        .collect::<Vec<_>>();
    let mut add = |ms: i64, amount: u64| {
        let offset = (ms - start) / DAY_MS;
        if let Ok(index) = usize::try_from(offset)
            && let Some(cell) = cells.get_mut(index)
        {
            cell.count = cell.count.saturating_add(amount);
        }
    };
    for execution in executions {
        if let Some(ms) = parse_ms(&execution.requested_at) {
            add(
                ms,
                u64::try_from(execution.credential_references.len()).unwrap_or(0),
            );
        }
    }
    for event in events {
        if event.credential_id.is_some()
            && let Some(ms) = parse_ms(&event.timestamp)
        {
            add(ms, 1);
        }
    }
    let max = cells.iter().map(|cell| cell.count).max().unwrap_or(0);
    ActivityHeatmap { cells, max }
}

fn credential_recent(
    payload: &StructuredVaultPayload,
    window: &Window,
    executions: &[&ExecutionRecord],
    events: &[&UsageEventRecord],
    names: &BTreeMap<String, String>,
) -> Vec<CredentialActivityRow> {
    let mut rows = Vec::new();
    for execution in executions {
        if execution.credential_references.is_empty() {
            rows.push(CredentialActivityRow {
                timestamp: execution.requested_at.clone(),
                credential_id: None,
                credential_name: None,
                operation: "execution".into(),
                source: "execution".into(),
                result: execution.status.clone(),
            });
            continue;
        }
        for reference in execution.credential_references.iter().take(3) {
            rows.push(CredentialActivityRow {
                timestamp: execution.requested_at.clone(),
                credential_id: Some(reference.credential_id.clone()),
                credential_name: credential_name(names, &reference.credential_id),
                operation: "injection".into(),
                source: "execution".into(),
                result: execution.status.clone(),
            });
        }
    }
    for event in events {
        if event.credential_id.is_none() {
            continue;
        }
        let credential_id = event.credential_id.clone().unwrap_or_default();
        rows.push(CredentialActivityRow {
            timestamp: event.timestamp.clone(),
            credential_name: credential_name(names, &credential_id),
            credential_id: Some(credential_id),
            operation: credential_event_operation(event)
                .unwrap_or("event")
                .to_owned(),
            source: "event".into(),
            result: event.status.clone(),
        });
    }
    for item in active_items(payload) {
        if window.contains(&item.updated_at) {
            rows.push(CredentialActivityRow {
                timestamp: item.updated_at.clone(),
                credential_id: Some(item.id.clone()),
                credential_name: Some(item.title.clone()),
                operation: "updated".into(),
                source: "vault".into(),
                result: "recorded".into(),
            });
        }
    }
    rows.sort_by(|left, right| right.timestamp.cmp(&left.timestamp));
    rows.truncate(20);
    rows
}

fn execution_matches_filters(execution: &ExecutionRecord, request: &AnalyticsRequest) -> bool {
    request
        .project_id
        .as_deref()
        .is_none_or(|id| execution.project_id == id)
        && request.environment_id.as_deref().is_none_or(|id| {
            execution
                .environment_ids
                .iter()
                .any(|candidate| candidate == id)
        })
        && request
            .agent_id
            .as_deref()
            .is_none_or(|id| execution.agent_id.as_deref() == Some(id))
        && request
            .outcome
            .as_deref()
            .is_none_or(|id| execution_outcome(execution).0 == id)
}

const ACTIVE_STATUSES: [&str; 7] = [
    "requested",
    "resolving",
    "awaiting-authorization",
    "awaiting-approval",
    "authorized",
    "starting",
    "running",
];

fn execution_is_active(status: &str) -> bool {
    ACTIVE_STATUSES.contains(&status)
}

fn outcome(status: &str) -> (&'static str, &'static str) {
    match status {
        "completed" => ("completed", "Completed"),
        "failed" => ("failed", "Failed"),
        "denied" => ("denied", "Denied"),
        "cancelled" => ("cancelled", "Cancelled"),
        "timed-out" => ("timed-out", "Timed out"),
        "interrupted" => ("interrupted", "Interrupted"),
        "terminated" => ("terminated", "Terminated"),
        value if execution_is_active(value) => ("active", "Active"),
        _ => ("other", "Other"),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OutcomeCount {
    pub id: String,
    pub label: String,
    pub count: u64,
    /// Active outcomes are shown separately from finished outcomes.
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectsOverview {
    pub total_projects: u64,
    pub total_environments: u64,
    pub executions: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub references: u64,
    pub active_executions: u64,
    pub attention: u64,
    pub last_recorded_at: Option<String>,
    /// Window executions that finished with exit code 0 and no failure
    /// classification. A managed run that exits non-zero is recorded as
    /// `completed` by the engine and is therefore counted here as failed.
    pub successful_executions: u64,
    /// Terminal window executions that are not successes (see above).
    pub failed_executions: u64,
    /// Terminal window executions (excludes active and `unknown` records).
    pub finished_executions: u64,
    /// Distinct credentials referenced by current environment configuration.
    pub linked_credentials: u64,
    /// Distinct recorded agent identities in the window. Zero when every
    /// execution is unattributed; agent identity is never inferred.
    pub recorded_agent_identities: u64,
    /// Window executions with no recorded agent identity.
    pub unattributed_executions: u64,
    /// Successful executions divided by finished executions in the window.
    /// Null when no finished execution exists; unfinished records are excluded.
    pub success_rate: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectUsageRow {
    pub project_id: String,
    pub name: String,
    pub executions: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub duration_ms: u64,
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnvironmentUsageRow {
    /// Stable identity: project id plus environment id.
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub environment_id: String,
    pub environment_name: String,
    pub executions: u64,
    pub successful: u64,
    pub failed: u64,
    pub denied: u64,
    pub configured_variables: u64,
    pub credential_references: u64,
    /// The environment no longer exists in the project configuration.
    pub missing: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentUsageRow {
    pub agent_id: Option<String>,
    pub label: String,
    /// `recorded` when the execution carried a trusted agent identity;
    /// `unknown` otherwise. Never inferred from a process name.
    pub source: String,
    pub executions: u64,
    pub successful: u64,
    pub deliveries: u64,
    pub denied: u64,
    pub references: u64,
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DurationStats {
    pub recorded: u64,
    pub median_ms: Option<u64>,
    pub average_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub longest_ms: Option<u64>,
    pub buckets: Vec<CategoryCount>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActiveExecutionRow {
    pub execution_id: String,
    pub project_id: String,
    pub project_name: String,
    pub environment_names: Vec<String>,
    pub executable: String,
    pub status: String,
    pub process_id: Option<u32>,
    pub runner_process_id: u32,
    pub agent_id: Option<String>,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub age_ms: u64,
    /// The record is older than the staleness bound; its process state has not
    /// been verified here and the UI must not present it as running.
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ThresholdCrossing {
    pub timestamp: String,
    pub projected: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ForecastPoint {
    pub start: String,
    pub label: String,
    pub actual: Option<u64>,
    pub projected: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageForecast {
    pub metric: String,
    pub enabled: bool,
    pub reason: Option<String>,
    pub observed: u64,
    pub elapsed_fraction: f64,
    pub projected_total: u64,
    pub likely_low: u64,
    pub likely_high: u64,
    pub threshold: Option<u64>,
    pub threshold_crossing: Option<ThresholdCrossing>,
    pub points: Vec<ForecastPoint>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectFinding {
    pub project_id: String,
    pub project_name: String,
    pub kind: String,
    /// `info`, `warning`, or `critical`; the kind remains authoritative.
    pub severity: String,
    pub detail: String,
    /// Concrete corrective action available to the user.
    pub action: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExecutionRow {
    pub execution_id: String,
    pub project_id: String,
    pub project_name: String,
    pub status: String,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub agent_id: Option<String>,
    pub environment_names: Vec<String>,
    pub executable: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnvironmentConfigRow {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub environment_id: String,
    pub environment_name: String,
    pub configured_variables: u64,
    pub direct_values: u64,
    pub credential_references: u64,
    pub unresolved_references: u64,
    pub resolved_references: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExecutableUsageRow {
    pub executable: String,
    pub executions: u64,
    pub successful: u64,
    pub denied: u64,
    pub references: u64,
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectHeatmaps {
    pub executions: ActivityHeatmap,
    pub injections: ActivityHeatmap,
    /// Denied execution records only; allow decisions are not persisted.
    pub denials: ActivityHeatmap,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProjectsDashboard {
    pub generated_at: String,
    pub range: AnalyticsRange,
    pub overview: ProjectsOverview,
    pub series: AnalyticsSeries,
    pub heatmap: ActivityHeatmap,
    pub outcomes: Vec<OutcomeCount>,
    pub projects: Vec<ProjectUsageRow>,
    pub environments: Vec<EnvironmentUsageRow>,
    pub agents: Vec<AgentUsageRow>,
    pub duration: DurationStats,
    pub active: Vec<ActiveExecutionRow>,
    pub forecast: UsageForecast,
    pub attention: Vec<ProjectFinding>,
    pub recent: Vec<ExecutionRow>,
    pub retention: RetentionSummary,
    pub coverage: CoverageSummary,
    pub outcome_series: OutcomeSeries,
    /// Current configuration completeness per project: direct encrypted
    /// values versus credential references. Completeness is not a
    /// cryptographic guarantee.
    pub configurations: Vec<ProjectConfigSummary>,
    /// Sanitized failure-classification codes from finished executions.
    pub failure_classes: Vec<FailureClassRow>,
    pub dependencies: Vec<CredentialDependencyEdge>,
    /// Recorded denied executions grouped by project, environment, and
    /// request source.
    pub policy_denials: Vec<PolicyDenialGroup>,
    /// Current configured environment inventory, including inactive environments.
    pub environment_inventory: Vec<EnvironmentConfigRow>,
    /// Executable identities ranked by recorded managed executions.
    pub executables: Vec<ExecutableUsageRow>,
    /// Daily calendars for supported execution event families.
    pub heatmaps: ProjectHeatmaps,
    /// Current attention findings grouped by engine kind.
    pub finding_distribution: Vec<CategoryCount>,
}

fn normalized_metric(metric: Option<&str>) -> &'static str {
    match metric {
        Some("deliveries") => "deliveries",
        Some("denied") => "denied",
        Some("duration") => "duration",
        Some("references") => "references",
        _ => "executions",
    }
}

#[allow(clippy::too_many_lines)]
fn forecast(
    window: &Window,
    buckets: &[SeriesBucket],
    metric: &str,
    threshold: Option<u64>,
    now_ms: i64,
) -> UsageForecast {
    let span = window.span_ms().max(1);
    let elapsed = (now_ms.clamp(window.since_ms, window.until_ms) - window.since_ms).max(0);
    #[allow(clippy::cast_precision_loss)]
    let fraction = elapsed as f64 / span as f64;
    let observed = buckets
        .iter()
        .filter(|bucket| parse_ms(&bucket.start).is_some_and(|ms| ms <= now_ms))
        .map(|bucket| bucket.metric(metric))
        .sum::<u64>();
    let mut reason = None;
    if observed < FORECAST_MIN_OBSERVED {
        reason = Some("Not enough recorded activity in this period.".to_owned());
    } else if fraction < FORECAST_MIN_ELAPSED {
        reason = Some("The period is too early to project reliably.".to_owned());
    } else if fraction >= 1.0 {
        reason = Some("The period is complete; nothing is projected.".to_owned());
    }
    let enabled = reason.is_none();
    #[allow(clippy::cast_precision_loss)]
    let observed_f = observed as f64;
    let rate = if enabled {
        observed_f / fraction
    } else {
        observed_f
    };
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let projected_total = rate.round().clamp(0.0, u64::MAX as f64) as u64;
    let spread = if enabled {
        Z80 * observed_f.sqrt() / fraction
    } else {
        0.0
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let likely_low = ((rate - spread).max(observed_f)).round() as u64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let likely_high = ((rate + spread).max(observed_f)).round() as u64;
    let threshold_crossing = threshold.and_then(|limit| {
        if !enabled {
            return None;
        }
        let mut cumulative = 0_u64;
        let mut actual_crossing = None;
        for bucket in buckets {
            let Some(start) = parse_ms(&bucket.start) else {
                continue;
            };
            if start > now_ms {
                break;
            }
            cumulative = cumulative.saturating_add(bucket.metric(metric));
            if cumulative >= limit {
                actual_crossing = Some(bucket.start.clone());
                break;
            }
        }
        if let Some(timestamp) = actual_crossing {
            return Some(ThresholdCrossing {
                timestamp,
                projected: false,
            });
        }
        #[allow(clippy::cast_precision_loss)]
        let per_ms = observed_f / elapsed.max(1) as f64;
        if per_ms <= 0.0 {
            return None;
        }
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let crossing = (now_ms as f64 + (limit.saturating_sub(observed)) as f64 / per_ms) as i64;
        (crossing <= window.until_ms).then(|| ThresholdCrossing {
            timestamp: format_ms(crossing),
            projected: true,
        })
    });
    let points = buckets
        .iter()
        .enumerate()
        .map(|(index, bucket)| {
            let start = window.bucket_start_ms(index);
            let end = start.saturating_add(window.bucket_ms);
            let in_past = start <= now_ms;
            let actual = in_past.then(|| {
                buckets
                    .iter()
                    .take(index + 1)
                    .map(|candidate| candidate.metric(metric))
                    .sum()
            });
            let projected = (enabled && end > now_ms).then(|| {
                #[allow(clippy::cast_precision_loss)]
                let remaining_fraction = (end.min(window.until_ms) - now_ms) as f64 / span as f64;
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let value =
                    (observed_f + (observed_f / fraction) * remaining_fraction).round() as u64;
                value
            });
            ForecastPoint {
                start: bucket.start.clone(),
                label: bucket.label.clone(),
                actual,
                projected,
            }
        })
        .collect();
    UsageForecast {
        metric: metric.to_owned(),
        enabled,
        reason,
        observed,
        elapsed_fraction: fraction,
        projected_total,
        likely_low,
        likely_high,
        threshold,
        threshold_crossing,
        points,
    }
}

fn duration_stats(executions: &[&ExecutionRecord]) -> DurationStats {
    let mut samples = executions
        .iter()
        .filter_map(|execution| execution.duration_ms)
        .collect::<Vec<_>>();
    samples.sort_unstable();
    let recorded = u64::try_from(samples.len()).unwrap_or(0);
    if samples.is_empty() {
        return DurationStats {
            recorded,
            median_ms: None,
            average_ms: None,
            p95_ms: None,
            longest_ms: None,
            buckets: duration_buckets(&samples),
        };
    }
    let total = samples
        .iter()
        .fold(0_u64, |sum, value| sum.saturating_add(*value));
    let median = if samples.len() % 2 == 1 {
        samples[samples.len() / 2]
    } else {
        let left = samples[samples.len() / 2 - 1];
        let right = samples[samples.len() / 2];
        u64::midpoint(left, right)
    };
    let index = ((samples.len() * 95).div_ceil(100)).saturating_sub(1);
    DurationStats {
        recorded,
        median_ms: Some(median),
        average_ms: Some(total / recorded.max(1)),
        p95_ms: Some(samples[index.min(samples.len() - 1)]),
        longest_ms: samples.last().copied(),
        buckets: duration_buckets(&samples),
    }
}

fn duration_buckets(samples: &[u64]) -> Vec<CategoryCount> {
    let mut counts = [0_u64; 5];
    for sample in samples {
        let index = match *sample {
            0..=999 => 0,
            1_000..=4_999 => 1,
            5_000..=29_999 => 2,
            30_000..=119_999 => 3,
            _ => 4,
        };
        counts[index] = counts[index].saturating_add(1);
    }
    ["<1s", "1-5s", "5-30s", "30s-2m", "2m+"]
        .iter()
        .zip(counts)
        .map(|(label, count)| CategoryCount {
            id: (*label).to_owned(),
            label: (*label).to_owned(),
            count,
        })
        .collect()
}

fn project_name(
    project: Option<&ProjectRecord>,
    execution_project: &str,
    project_id: &str,
) -> String {
    project
        .map(|value| value.name.clone())
        .or_else(|| (!execution_project.is_empty()).then(|| execution_project.to_owned()))
        .unwrap_or_else(|| {
            if project_id.is_empty() {
                "Deleted project".into()
            } else {
                project_id.to_owned()
            }
        })
}

fn environment_identity(project_id: &str, environment_id: &str) -> String {
    format!("{project_id}::{environment_id}")
}

#[allow(clippy::too_many_lines)]
pub(crate) fn projects_dashboard(
    payload: &StructuredVaultPayload,
    request: &AnalyticsRequest,
    now_ms: i64,
) -> Result<ProjectsDashboard, CredentialError> {
    let window = resolve_window(request, now_ms)?;
    let executions = payload
        .executions
        .iter()
        .filter(|execution| {
            window.contains(&execution.requested_at)
                && execution_matches_filters(execution, request)
        })
        .collect::<Vec<_>>();
    let events = payload
        .usage_events
        .iter()
        .filter(|event| {
            window.contains(&event.timestamp)
                && request
                    .project_id
                    .as_deref()
                    .is_none_or(|id| event.project_id.as_deref() == Some(id))
                && request
                    .environment_id
                    .as_deref()
                    .is_none_or(|id| event.environment_id.as_deref() == Some(id))
                && request
                    .agent_id
                    .as_deref()
                    .is_none_or(|id| event.agent_id.as_deref() == Some(id))
        })
        .collect::<Vec<_>>();
    let metric = normalized_metric(request.forecast_metric.as_deref());
    let series = build_series(&window, &executions, &events, metric);
    let heatmap = execution_heatmap(&window, &executions);

    let projects = payload
        .projects
        .iter()
        .map(|project| (project.id.clone(), project))
        .collect::<BTreeMap<_, _>>();
    let credentials = active_items(payload)
        .map(|item| (item.id.clone(), item))
        .collect::<BTreeMap<_, _>>();

    #[allow(clippy::type_complexity)]
    let mut per_project: BTreeMap<String, (u64, u64, u64, u64, Option<String>, String)> =
        BTreeMap::new();
    for execution in &executions {
        let entry = per_project.entry(execution.project_id.clone()).or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry
            .1
            .saturating_add(u64::try_from(execution.delivered_variable_count).unwrap_or(0));
        entry.2 = entry
            .2
            .saturating_add(u64::from(execution.status == "denied"));
        entry.3 = entry.3.saturating_add(execution.duration_ms.unwrap_or(0));
        entry.4 = max_timestamp(entry.4.take(), Some(execution.requested_at.clone()));
        if entry.5.is_empty() {
            entry.5.clone_from(&execution.project_name);
        }
    }
    let mut project_rows = per_project
        .into_iter()
        .map(
            |(id, (executions, deliveries, denied, duration, last, name))| ProjectUsageRow {
                project_id: id.clone(),
                name: project_name(projects.get(&id).copied(), &name, &id),
                executions,
                deliveries,
                denied,
                duration_ms: duration,
                last_recorded_at: last,
            },
        )
        .collect::<Vec<_>>();
    project_rows.sort_by(|left, right| {
        right
            .executions
            .cmp(&left.executions)
            .then(left.name.cmp(&right.name))
    });

    #[allow(clippy::type_complexity)]
    let mut per_environment: BTreeMap<(String, String), (u64, u64, u64, u64, String)> =
        BTreeMap::new();
    for execution in &executions {
        for (index, environment_id) in execution.environment_ids.iter().enumerate() {
            let name = execution
                .environment_names
                .get(index)
                .cloned()
                .unwrap_or_default();
            let entry = per_environment
                .entry((execution.project_id.clone(), environment_id.clone()))
                .or_insert_with(|| (0, 0, 0, 0, String::new()));
            entry.0 = entry.0.saturating_add(1);
            if execution_is_success(execution) {
                entry.1 = entry.1.saturating_add(1);
            } else if execution_is_finished(execution) {
                entry.2 = entry.2.saturating_add(1);
            }
            entry.3 = entry
                .3
                .saturating_add(u64::from(execution.status == "denied"));
            if entry.4.is_empty() {
                entry.4 = name;
            }
        }
    }
    let mut environment_rows = per_environment
        .into_iter()
        .map(
            |((project_id, environment_id), (executions, successful, failed, denied, name))| {
                let configured = projects.get(&project_id).and_then(|project| {
                    project
                        .environments
                        .iter()
                        .find(|environment| environment.id == environment_id)
                });
                let project_label =
                    project_name(projects.get(&project_id).copied(), "", &project_id);
                EnvironmentUsageRow {
                    id: environment_identity(&project_id, &environment_id),
                    project_id,
                    project_name: project_label,
                    environment_name: configured.map_or_else(
                        || {
                            if name.is_empty() {
                                "Deleted environment".into()
                            } else {
                                name.clone()
                            }
                        },
                        |environment| environment.name.clone(),
                    ),
                    environment_id,
                    executions,
                    successful,
                    failed,
                    denied,
                    configured_variables: configured.map_or(0, |environment| {
                        u64::try_from(environment.variables.len()).unwrap_or(0)
                    }),
                    credential_references: configured.map_or(0, |environment| {
                        u64::try_from(
                            environment
                                .variables
                                .iter()
                                .filter(|variable| {
                                    matches!(
                                        &variable.source,
                                        EnvironmentValueSourceRecord::CredentialReference { .. }
                                    )
                                })
                                .count(),
                        )
                        .unwrap_or(0)
                    }),
                    missing: configured.is_none(),
                }
            },
        )
        .collect::<Vec<_>>();
    environment_rows.sort_by(|left, right| {
        right
            .executions
            .cmp(&left.executions)
            .then(left.project_name.cmp(&right.project_name))
            .then(left.environment_name.cmp(&right.environment_name))
    });

    #[allow(clippy::type_complexity)]
    let mut agents: BTreeMap<Option<String>, (u64, u64, u64, u64, u64, Option<String>)> =
        BTreeMap::new();
    for execution in &executions {
        let entry = agents.entry(execution.agent_id.clone()).or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry
            .1
            .saturating_add(u64::try_from(execution.delivered_variable_count).unwrap_or(0));
        entry.2 = entry
            .2
            .saturating_add(u64::from(execution.status == "denied"));
        entry.3 = entry
            .3
            .saturating_add(u64::from(execution_is_success(execution)));
        entry.4 = entry
            .4
            .saturating_add(u64::try_from(execution.credential_references.len()).unwrap_or(0));
        entry.5 = max_timestamp(entry.5.take(), Some(execution.requested_at.clone()));
    }
    let agent_rows = agents
        .into_iter()
        .map(
            |(agent_id, (executions, deliveries, denied, successful, references, last))| {
                AgentUsageRow {
                    label: agent_id
                        .clone()
                        .unwrap_or_else(|| "No agent identity".into()),
                    source: if agent_id.is_some() {
                        "recorded".into()
                    } else {
                        "unknown".into()
                    },
                    agent_id,
                    executions,
                    successful,
                    deliveries,
                    denied,
                    references,
                    last_recorded_at: last,
                }
            },
        )
        .collect::<Vec<_>>();

    let mut outcome_counts: BTreeMap<&'static str, (u64, bool, &'static str)> = BTreeMap::new();
    for execution in &executions {
        let (id, label) = execution_outcome(execution);
        let entry =
            outcome_counts
                .entry(id)
                .or_insert((0, execution_is_active(&execution.status), label));
        entry.0 = entry.0.saturating_add(1);
    }
    let outcomes = outcome_counts
        .into_iter()
        .map(|(id, (count, active, label))| OutcomeCount {
            id: id.to_owned(),
            label: label.to_owned(),
            count,
            active,
        })
        .collect();

    let duration = duration_stats(&executions);

    let active = payload
        .executions
        .iter()
        .filter(|execution| execution_is_active(&execution.status))
        .filter(|execution| execution_matches_filters(execution, request))
        .map(|execution| {
            let anchor = execution
                .started_at
                .as_deref()
                .or(Some(execution.requested_at.as_str()))
                .and_then(parse_ms)
                .unwrap_or(now_ms);
            let age_ms = u64::try_from((now_ms - anchor).max(0)).unwrap_or(0);
            ActiveExecutionRow {
                execution_id: execution.id.clone(),
                project_id: execution.project_id.clone(),
                project_name: project_name(
                    projects.get(&execution.project_id).copied(),
                    &execution.project_name,
                    &execution.project_id,
                ),
                environment_names: execution.environment_names.clone(),
                executable: execution.executable.clone(),
                status: execution.status.clone(),
                process_id: execution.process_id,
                runner_process_id: execution.runner_process_id,
                agent_id: execution.agent_id.clone(),
                requested_at: execution.requested_at.clone(),
                started_at: execution.started_at.clone(),
                age_ms,
                stale: age_ms >= STALE_EXECUTION_MS,
            }
        })
        .collect::<Vec<_>>();
    let mut active = active;
    active.sort_by_key(|row| std::cmp::Reverse(row.age_ms));

    let mut findings = Vec::new();
    for row in &project_rows {
        if row.denied > 0 {
            findings.push(ProjectFinding {
                project_id: row.project_id.clone(),
                project_name: row.name.clone(),
                kind: "denied-executions".into(),
                severity: "warning".into(),
                detail: format!("{} denied execution(s) in this period.", row.denied),
                action: "Review the project policy and execution requirements.".into(),
            });
        }
    }
    for execution in &active {
        if execution.stale {
            findings.push(ProjectFinding {
                project_id: execution.project_id.clone(),
                project_name: execution.project_name.clone(),
                kind: "stale-execution".into(),
                severity: "warning".into(),
                detail: format!(
                    "Execution {} has been '{}' for {} minutes without a terminal record.",
                    execution.execution_id,
                    execution.status,
                    execution.age_ms / 60_000
                ),
                action: "Inspect the execution timeline; do not assume the process is live.".into(),
            });
        }
    }
    for project in &payload.projects {
        if project.environments.is_empty() {
            findings.push(ProjectFinding {
                project_id: project.id.clone(),
                project_name: project.name.clone(),
                kind: "no-environments".into(),
                severity: "info".into(),
                detail: "Project has no environments configured.".into(),
                action: "Create an environment for this project.".into(),
            });
        }
        for environment in &project.environments {
            for variable in &environment.variables {
                if let EnvironmentValueSourceRecord::CredentialReference { credential_id, .. } =
                    &variable.source
                    && !credentials.contains_key(credential_id)
                {
                    findings.push(ProjectFinding {
                        project_id: project.id.clone(),
                        project_name: project.name.clone(),
                        kind: "missing-credential-reference".into(),
                        severity: "critical".into(),
                        detail: format!(
                            "Environment '{}' variable '{}' references a credential that no longer exists.",
                            environment.name, variable.name
                        ),
                        action: "Open the environment and repair or replace the credential reference.".into(),
                    });
                }
            }
        }
    }
    for execution in &executions {
        for environment_id in &execution.environment_ids {
            let known = projects.get(&execution.project_id).is_some_and(|project| {
                project
                    .environments
                    .iter()
                    .any(|environment| &environment.id == environment_id)
            });
            if !known {
                findings.push(ProjectFinding {
                    project_id: execution.project_id.clone(),
                    project_name: project_name(projects.get(&execution.project_id).copied(), &execution.project_name, &execution.project_id),
                    kind: "removed-environment".into(),
                    severity: "info".into(),
                    detail: format!("Execution referenced environment {environment_id} that is no longer configured."),
                    action: "Review the removed environment before changing dependent configuration.".into(),
                });
            }
        }
    }
    findings.sort_by(|left, right| {
        left.project_name
            .cmp(&right.project_name)
            .then(left.kind.cmp(&right.kind))
    });
    findings.dedup_by(|left, right| {
        left.project_id == right.project_id
            && left.kind == right.kind
            && left.detail == right.detail
    });
    let attention_projects = findings
        .iter()
        .map(|finding| finding.project_id.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    let mut recent = executions
        .iter()
        .map(|execution| ExecutionRow {
            execution_id: execution.id.clone(),
            project_id: execution.project_id.clone(),
            project_name: project_name(
                projects.get(&execution.project_id).copied(),
                &execution.project_name,
                &execution.project_id,
            ),
            status: execution.status.clone(),
            requested_at: execution.requested_at.clone(),
            started_at: execution.started_at.clone(),
            completed_at: execution.completed_at.clone(),
            duration_ms: execution.duration_ms,
            agent_id: execution.agent_id.clone(),
            environment_names: execution.environment_names.clone(),
            executable: execution.executable.clone(),
        })
        .collect::<Vec<_>>();
    recent.sort_by(|left, right| right.requested_at.cmp(&left.requested_at));
    recent.truncate(20);

    let last_recorded_at = executions
        .iter()
        .map(|execution| execution.requested_at.clone())
        .chain(events.iter().map(|event| event.timestamp.clone()))
        .max();
    let forecast = forecast(
        &window,
        &series.buckets,
        metric,
        request.forecast_threshold,
        now_ms,
    );

    let coverage = coverage_summary(payload, &window);
    let outcome_series = outcome_series(&window, &executions);
    let successful_executions = u64::try_from(
        executions
            .iter()
            .filter(|execution| execution_is_success(execution))
            .count(),
    )
    .unwrap_or(0);
    let finished_executions = u64::try_from(
        executions
            .iter()
            .filter(|execution| execution_is_finished(execution))
            .count(),
    )
    .unwrap_or(0);
    let failed_executions = finished_executions.saturating_sub(successful_executions);
    let mut linked_ids: BTreeSet<&str> = BTreeSet::new();
    let mut configurations: Vec<ProjectConfigSummary> = Vec::new();
    for project in &payload.projects {
        let mut configured: u64 = 0;
        let mut direct_values: u64 = 0;
        let mut credential_references: u64 = 0;
        let mut unresolved: u64 = 0;
        let mut linked: BTreeSet<String> = BTreeSet::new();
        for environment in &project.environments {
            for variable in &environment.variables {
                configured = configured.saturating_add(1);
                if let EnvironmentValueSourceRecord::CredentialReference { credential_id, .. } =
                    &variable.source
                {
                    credential_references = credential_references.saturating_add(1);
                    linked.insert(credential_id.clone());
                    linked_ids.insert(credential_id.as_str());
                    if !credentials.contains_key(credential_id) {
                        unresolved = unresolved.saturating_add(1);
                    }
                } else {
                    direct_values = direct_values.saturating_add(1);
                }
            }
        }
        let row = project_rows
            .iter()
            .find(|candidate| candidate.project_id == project.id);
        configurations.push(ProjectConfigSummary {
            project_id: project.id.clone(),
            name: project.name.clone(),
            icon: project.icon.clone(),
            environments: u64::try_from(project.environments.len()).unwrap_or(0),
            configured_variables: configured,
            direct_values,
            credential_references,
            unresolved_references: unresolved,
            resolved_references: credential_references.saturating_sub(unresolved),
            linked_credentials: u64::try_from(linked.len()).unwrap_or(0),
            recorded_executions: row.map_or(0, |candidate| candidate.executions),
            last_recorded_at: row.and_then(|candidate| candidate.last_recorded_at.clone()),
            findings: u64::try_from(
                findings
                    .iter()
                    .filter(|finding| finding.project_id == project.id)
                    .count(),
            )
            .unwrap_or(0),
        });
    }
    let linked_credentials = u64::try_from(linked_ids.len()).unwrap_or(0);
    let mut failure_map: BTreeMap<String, u64> = BTreeMap::new();
    for execution in &executions {
        if !execution_is_finished(execution) || execution_is_success(execution) {
            continue;
        }
        let id = execution
            .failure_classification
            .clone()
            .unwrap_or_else(|| execution.status.clone());
        *failure_map.entry(id).or_insert(0) += 1;
    }
    let mut failure_classes: Vec<FailureClassRow> = failure_map
        .into_iter()
        .map(|(id, count)| FailureClassRow {
            label: id.clone(),
            id,
            count,
        })
        .collect();
    failure_classes
        .sort_by(|left, right| right.count.cmp(&left.count).then(left.id.cmp(&right.id)));
    failure_classes.truncate(24);
    let mut edge_map: BTreeMap<(String, String), EdgeAccum> = BTreeMap::new();
    for execution in &executions {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for reference in &execution.credential_references {
            let entry = edge_map
                .entry((
                    reference.credential_id.clone(),
                    execution.project_id.clone(),
                ))
                .or_default();
            entry.references = entry.references.saturating_add(1);
            if seen.insert(reference.credential_id.as_str()) {
                entry.executions = entry.executions.saturating_add(1);
            }
            entry.last = max_timestamp(entry.last.take(), Some(execution.requested_at.clone()));
        }
    }
    for project in &payload.projects {
        for environment in &project.environments {
            for variable in &environment.variables {
                if let EnvironmentValueSourceRecord::CredentialReference { credential_id, .. } =
                    &variable.source
                {
                    edge_map
                        .entry((credential_id.clone(), project.id.clone()))
                        .or_default();
                }
            }
        }
    }
    let mut dependencies: Vec<CredentialDependencyEdge> = edge_map
        .into_iter()
        .map(
            |((credential_id, project_id), accum)| CredentialDependencyEdge {
                credential_name: credentials.get(&credential_id).map_or_else(
                    || "Deleted credential".to_owned(),
                    |item| item.title.clone(),
                ),
                project_name: project_name(projects.get(&project_id).copied(), "", &project_id),
                credential_id,
                project_id,
                references: accum.references,
                executions: accum.executions,
                last_recorded_at: accum.last,
            },
        )
        .collect();
    dependencies.sort_by(|left, right| {
        right
            .references
            .cmp(&left.references)
            .then(left.credential_name.cmp(&right.credential_name))
            .then(left.project_name.cmp(&right.project_name))
    });
    dependencies.truncate(200);
    let mut denial_map: BTreeMap<String, PolicyDenialGroup> = BTreeMap::new();
    let mut insert_denial = |id: String, denied: u64| {
        if denied == 0 {
            return;
        }
        let entry = denial_map.entry(id.clone()).or_insert(PolicyDenialGroup {
            label: id.clone(),
            id: id.clone(),
            denied: 0,
        });
        entry.denied = entry.denied.saturating_add(denied);
    };
    for row in &project_rows {
        insert_denial(format!("project::{}", row.project_id), row.denied);
    }
    for execution in &executions {
        if execution.status != "denied" {
            continue;
        }
        for environment_id in &execution.environment_ids {
            insert_denial(
                format!("environment::{}::{}", execution.project_id, environment_id),
                1,
            );
        }
        insert_denial(
            format!(
                "agent::{}",
                execution.agent_id.as_deref().unwrap_or("unattributed")
            ),
            1,
        );
    }
    let mut policy_denials: Vec<PolicyDenialGroup> = denial_map.into_values().collect();
    policy_denials
        .sort_by(|left, right| right.denied.cmp(&left.denied).then(left.id.cmp(&right.id)));
    policy_denials.truncate(24);
    let recorded_agent_identities = u64::try_from(
        agent_rows
            .iter()
            .filter(|row| row.agent_id.is_some())
            .count(),
    )
    .unwrap_or(0);
    let unattributed_executions = u64::try_from(
        executions
            .iter()
            .filter(|execution| execution.agent_id.is_none())
            .count(),
    )
    .unwrap_or(0);

    let mut environment_inventory = Vec::new();
    for project in &payload.projects {
        if request
            .project_id
            .as_deref()
            .is_some_and(|id| id != project.id)
        {
            continue;
        }
        for environment in &project.environments {
            if request
                .environment_id
                .as_deref()
                .is_some_and(|id| id != environment.id)
            {
                continue;
            }
            let mut direct_values = 0_u64;
            let mut credential_references = 0_u64;
            let mut unresolved_references = 0_u64;
            for variable in &environment.variables {
                if let EnvironmentValueSourceRecord::CredentialReference { credential_id, .. } =
                    &variable.source
                {
                    credential_references = credential_references.saturating_add(1);
                    if !credentials.contains_key(credential_id) {
                        unresolved_references = unresolved_references.saturating_add(1);
                    }
                } else {
                    direct_values = direct_values.saturating_add(1);
                }
            }
            environment_inventory.push(EnvironmentConfigRow {
                id: environment_identity(&project.id, &environment.id),
                project_id: project.id.clone(),
                project_name: project.name.clone(),
                environment_id: environment.id.clone(),
                environment_name: environment.name.clone(),
                configured_variables: u64::try_from(environment.variables.len()).unwrap_or(0),
                direct_values,
                credential_references,
                unresolved_references,
                resolved_references: credential_references.saturating_sub(unresolved_references),
            });
        }
    }

    let mut executable_map: BTreeMap<String, (u64, u64, u64, u64, Option<String>)> =
        BTreeMap::new();
    for execution in &executions {
        let entry = executable_map
            .entry(execution.executable.clone())
            .or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry
            .1
            .saturating_add(u64::from(execution_is_success(execution)));
        entry.2 = entry
            .2
            .saturating_add(u64::from(execution.status == "denied"));
        entry.3 = entry
            .3
            .saturating_add(u64::try_from(execution.credential_references.len()).unwrap_or(0));
        entry.4 = max_timestamp(entry.4.take(), Some(execution.requested_at.clone()));
    }
    let mut executables: Vec<ExecutableUsageRow> = executable_map
        .into_iter()
        .map(
            |(executable, (executions, successful, denied, references, last))| ExecutableUsageRow {
                executable,
                executions,
                successful,
                denied,
                references,
                last_recorded_at: last,
            },
        )
        .collect();
    executables.sort_by(|left, right| {
        right
            .executions
            .cmp(&left.executions)
            .then(left.executable.cmp(&right.executable))
    });
    executables.truncate(24);

    let heatmaps = ProjectHeatmaps {
        executions: heatmap.clone(),
        injections: execution_heatmap_weighted(&window, &executions, |execution| {
            u64::try_from(execution.credential_references.len()).unwrap_or(0)
        }),
        denials: execution_heatmap_weighted(&window, &executions, |execution| {
            u64::from(execution.status == "denied")
        }),
    };
    let mut finding_counts: BTreeMap<String, u64> = BTreeMap::new();
    for finding in &findings {
        *finding_counts.entry(finding.kind.clone()).or_insert(0) += 1;
    }
    let finding_distribution: Vec<CategoryCount> = finding_counts
        .into_iter()
        .map(|(id, count)| CategoryCount {
            label: id.clone(),
            id,
            count,
        })
        .collect();

    Ok(ProjectsDashboard {
        generated_at: format_ms(now_ms),
        range: window.range(),
        overview: ProjectsOverview {
            total_projects: u64::try_from(payload.projects.len()).unwrap_or(0),
            total_environments: u64::try_from(
                payload
                    .projects
                    .iter()
                    .map(|project| project.environments.len())
                    .sum::<usize>(),
            )
            .unwrap_or(0),
            executions: series.totals.executions,
            deliveries: series.totals.deliveries,
            denied: series.totals.denied,
            references: series.totals.references,
            active_executions: u64::try_from(active.len()).unwrap_or(0),
            attention: u64::try_from(attention_projects).unwrap_or(0),
            last_recorded_at,
            successful_executions,
            failed_executions,
            finished_executions,
            linked_credentials,
            recorded_agent_identities,
            unattributed_executions,
            success_rate: if finished_executions == 0 {
                None
            } else {
                #[allow(clippy::cast_precision_loss)]
                Some(successful_executions as f64 / finished_executions as f64)
            },
        },
        series,
        heatmap,
        outcomes,
        projects: project_rows,
        environments: environment_rows,
        agents: agent_rows,
        duration,
        active,
        forecast,
        attention: findings,
        recent,
        retention: retention_summary(payload),
        coverage,
        outcome_series,
        configurations,
        failure_classes,
        dependencies,
        policy_denials,
        environment_inventory,
        executables,
        heatmaps,
        finding_distribution,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::activity::model::ExecutionCredentialReference;
    use crate::modules::credential::legacy::{
        LegacyFieldDefinition, LegacyFolder, LegacyGroup, LegacyItem, LegacySecureNote,
        LegacyTagDefinition, LegacyTemplate,
    };
    use crate::modules::project::model::{EnvironmentRecord, EnvironmentVariableRecord};

    const BASE: &str = "2026-01-01T00:00:00.000Z";

    fn base_ms() -> i64 {
        parse_ms(BASE).expect("base timestamp")
    }

    fn at(days: i64, hours: i64) -> String {
        format_ms(base_ms() + days * DAY_MS + hours * HOUR_MS)
    }

    fn payload() -> StructuredVaultPayload {
        StructuredVaultPayload {
            version: 1,
            vault_id: "vault-test".into(),
            project_contexts: Vec::new(),
            groups: Vec::new(),
            items: Vec::new(),
            folders: Vec::new(),
            tag_definitions: Vec::new(),
            secure_notes: Vec::new(),
            projects: Vec::new(),
            run_configurations: Vec::new(),
            usage_events: Vec::new(),
            executions: Vec::new(),
            organization_migration: None,
            attachments: Vec::new(),
            history: Vec::new(),
            snapshots: None,
            execution_policy: None,
            policy_candidates: None,
        }
    }

    fn execution(id: &str, status: &str, requested_at: &str) -> ExecutionRecord {
        ExecutionRecord {
            id: id.into(),
            correlation_id: format!("corr-{id}"),
            vault_id: "vault-test".into(),
            profile_id: None,
            database_id: None,
            project_id: "proj-1".into(),
            project_name: "Checkout".into(),
            environment_ids: vec!["env-1".into()],
            environment_names: vec!["Development".into()],
            environment_revisions: vec![1],
            credential_references: Vec::new(),
            requester: "tester".into(),
            request_source: "desktop".into(),
            agent_id: None,
            working_directory: "C:/work".into(),
            executable: "node".into(),
            arguments: Vec::new(),
            process_id: Some(10),
            runner_process_id: 11,
            status: status.into(),
            requested_at: requested_at.into(),
            started_at: Some(requested_at.into()),
            completed_at: None,
            duration_ms: Some(1_500),
            authorized_variable_count: 0,
            delivered_variable_count: 2,
            run_configuration_id: None,
            run_configuration_name: None,
            overridden_variable_count: 0,
            conflict_strategy: None,
            exit_code: None,
            failure_classification: None,
            termination_reason: None,
            cleanup_outcome: None,
            revision: 1,
        }
    }

    fn event(
        id: &str,
        event_type: &str,
        credential_id: Option<&str>,
        timestamp: &str,
    ) -> UsageEventRecord {
        UsageEventRecord {
            id: id.into(),
            execution_id: Some("exec-1".into()),
            sequence: 1,
            event_type: event_type.into(),
            resource_type: "credential".into(),
            resource_id: credential_id.map(str::to_owned),
            project_id: Some("proj-1".into()),
            environment_id: Some("env-1".into()),
            credential_id: credential_id.map(str::to_owned),
            vault_id: "vault-test".into(),
            profile_id: None,
            agent_id: None,
            status: "recorded".into(),
            timestamp: timestamp.into(),
            metadata: None,
        }
    }

    fn credential_ref(credential_id: &str) -> ExecutionCredentialReference {
        ExecutionCredentialReference {
            credential_id: credential_id.into(),
            credential_revision: 1,
            field_key: "token".into(),
        }
    }

    fn environment(project_id: &str, id: &str, name: &str) -> EnvironmentRecord {
        EnvironmentRecord {
            id: id.into(),
            project_id: project_id.into(),
            vault_id: "vault-test".into(),
            name: name.into(),
            normalized_name: name.to_lowercase(),
            description: None,
            working_directory: None,
            variables: Vec::new(),
            history: Vec::new(),
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }
    }

    fn project(id: &str, name: &str, environments: Vec<EnvironmentRecord>) -> ProjectRecord {
        ProjectRecord {
            id: id.into(),
            vault_id: "vault-test".into(),
            name: name.into(),
            normalized_name: name.to_lowercase(),
            description: None,
            icon: None,
            color: None,
            working_directory: None,
            default_environment_id: environments
                .first()
                .map(|environment| environment.id.clone()),
            environments,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }
    }

    fn variable(name: &str, source: EnvironmentValueSourceRecord) -> EnvironmentVariableRecord {
        EnvironmentVariableRecord {
            id: format!("var-{name}"),
            name: name.into(),
            source,
            sensitive: true,
            description: None,
            required: true,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }
    }

    fn week() -> AnalyticsRequest {
        AnalyticsRequest {
            since: Some(at(0, 0)),
            until: Some(at(7, 0)),
            ..Default::default()
        }
    }

    #[test]
    fn window_defaults_and_rejects_invalid_ranges() {
        let now = base_ms() + 10 * DAY_MS;
        let window = resolve_window(&AnalyticsRequest::default(), now).expect("window");
        assert_eq!(window.since_ms, now - 7 * DAY_MS);
        assert_eq!(window.until_ms, now);
        assert_eq!(window.bucket, "day");
        assert!(
            resolve_window(
                &AnalyticsRequest {
                    since: Some(at(2, 0)),
                    until: Some(at(1, 0)),
                    ..Default::default()
                },
                now
            )
            .is_err()
        );
        assert!(
            resolve_window(
                &AnalyticsRequest {
                    since: Some(at(0, 0)),
                    until: Some(at(91, 0)),
                    ..Default::default()
                },
                now
            )
            .is_err()
        );
        assert!(
            resolve_window(
                &AnalyticsRequest {
                    since: Some(at(0, 0)),
                    until: Some(at(8, 0)),
                    bucket: Some("hour".into()),
                    ..Default::default()
                },
                now
            )
            .is_err()
        );
    }

    #[test]
    fn credential_series_totals_match_recorded_records() {
        let mut payload = payload();
        let mut first = execution("exec-1", "completed", &at(1, 0));
        first.credential_references = vec![credential_ref("cred-1")];
        first.delivered_variable_count = 2;
        let mut second = execution("exec-2", "denied", &at(2, 0));
        second.credential_references = vec![credential_ref("cred-1")];
        second.delivered_variable_count = 0;
        payload.executions = vec![first, second];
        payload.usage_events = vec![event(
            "evt-1",
            "credential-reveal",
            Some("cred-1"),
            &at(1, 1),
        )];
        let dashboard =
            credentials_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        assert_eq!(dashboard.series.totals.executions, 2);
        assert_eq!(dashboard.series.totals.deliveries, 2);
        assert_eq!(dashboard.series.totals.references, 2);
        assert_eq!(dashboard.series.totals.denied, 1);
        assert_eq!(dashboard.overview.recorded_references, 2);
        assert_eq!(dashboard.overview.denied_executions, 1);
        assert_eq!(
            dashboard
                .series
                .buckets
                .iter()
                .map(|bucket| bucket.executions)
                .sum::<u64>(),
            2
        );
        assert!(
            dashboard
                .distribution
                .iter()
                .any(|entry| entry.id == "injection" && entry.count == 2)
        );
        assert!(
            dashboard
                .distribution
                .iter()
                .any(|entry| entry.id == "denied" && entry.count == 1)
        );
        assert!(
            dashboard
                .distribution
                .iter()
                .any(|entry| entry.id == "reveal" && entry.count == 1)
        );
        assert_eq!(
            dashboard
                .series
                .buckets
                .iter()
                .map(|bucket| bucket.reveals)
                .sum::<u64>(),
            1
        );
        assert!(dashboard.series.previous.is_none());
    }

    #[test]
    fn project_dashboard_reports_outcomes_distributions_and_durations() {
        let mut payload = payload();
        payload.projects = vec![project(
            "proj-1",
            "Checkout",
            vec![environment("proj-1", "env-1", "Development")],
        )];
        let mut completed = execution("exec-1", "completed", &at(1, 0));
        completed.duration_ms = Some(1_000);
        completed.exit_code = Some(0);
        completed.agent_id = Some("agent-a".into());
        let mut failed = execution("exec-2", "failed", &at(1, 1));
        failed.duration_ms = Some(5_000);
        let mut denied = execution("exec-3", "denied", &at(2, 0));
        denied.duration_ms = None;
        let active = execution("exec-4", "running", &at(2, 1));
        payload.executions = vec![completed, failed, denied, active];
        let dashboard =
            projects_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        assert_eq!(dashboard.overview.executions, 4);
        assert_eq!(dashboard.overview.active_executions, 1);
        let outcome = |id: &str| {
            dashboard
                .outcomes
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| entry.count)
        };
        assert_eq!(outcome("completed"), Some(1));
        assert_eq!(outcome("failed"), Some(1));
        assert_eq!(outcome("denied"), Some(1));
        assert_eq!(outcome("active"), Some(1));
        assert_eq!(dashboard.projects.len(), 1);
        assert_eq!(dashboard.projects[0].name, "Checkout");
        assert_eq!(dashboard.environments[0].id, "proj-1::env-1");
        assert_eq!(dashboard.environments[0].environment_name, "Development");
        assert!(!dashboard.environments[0].missing);
        assert_eq!(
            dashboard
                .agents
                .iter()
                .filter(|agent| agent.source == "unknown")
                .count(),
            1
        );
        assert!(
            dashboard
                .agents
                .iter()
                .any(|agent| agent.agent_id.as_deref() == Some("agent-a"))
        );
        // The running execution also carries a recorded duration.
        assert_eq!(dashboard.duration.recorded, 3);
        assert_eq!(dashboard.duration.median_ms, Some(1_500));
        assert_eq!(dashboard.duration.longest_ms, Some(5_000));
        assert!(dashboard.active[0].stale);
        assert!(
            dashboard
                .attention
                .iter()
                .any(|finding| finding.kind == "denied-executions")
        );
        assert!(
            dashboard
                .attention
                .iter()
                .any(|finding| finding.kind == "stale-execution")
        );
    }

    #[test]
    fn project_filter_scopes_the_series() {
        let mut payload = payload();
        payload.executions = vec![execution("exec-1", "completed", &at(1, 0)), {
            let mut other = execution("exec-2", "completed", &at(1, 0));
            other.project_id = "proj-2".into();
            other
        }];
        let request = AnalyticsRequest {
            project_id: Some("proj-1".into()),
            ..week()
        };
        let dashboard =
            projects_dashboard(&payload, &request, base_ms() + 7 * DAY_MS).expect("dashboard");
        assert_eq!(dashboard.overview.executions, 1);
        assert_eq!(dashboard.projects.len(), 1);
        assert_eq!(dashboard.projects[0].project_id, "proj-1");
    }

    #[test]
    fn forecast_gates_on_volume_and_period_progress() {
        let now = base_ms() + 4 * DAY_MS;
        let window = resolve_window(
            &AnalyticsRequest {
                since: Some(BASE.into()),
                until: Some(at(7, 0)),
                ..Default::default()
            },
            now,
        )
        .expect("window");
        let buckets = (0..window.bucket_count())
            .map(|index| SeriesBucket {
                start: window.bucket_start(index),
                label: String::new(),
                events: 0,
                executions: if window.bucket_start_ms(index) <= now {
                    3
                } else {
                    0
                },
                deliveries: 0,
                denied: 0,
                duration_ms: 0,
                references: 0,
                reveals: 0,
                copies: 0,
            })
            .collect::<Vec<_>>();
        let projected = forecast(&window, &buckets, "executions", Some(20), now);
        assert!(projected.enabled);
        assert_eq!(projected.observed, 15);
        assert_eq!(projected.projected_total, 26);
        assert_eq!(projected.likely_low, 18);
        assert_eq!(projected.likely_high, 35);
        let crossing = projected.threshold_crossing.expect("crossing");
        assert!(crossing.projected);

        let early_now = base_ms() + 2 * DAY_MS;
        let sparse = buckets
            .iter()
            .map(|bucket| SeriesBucket {
                executions: u64::from(parse_ms(&bucket.start).is_some_and(|ms| ms <= early_now)),
                ..bucket.clone()
            })
            .collect::<Vec<_>>();
        let gated = forecast(&window, &sparse, "executions", None, early_now);
        assert!(!gated.enabled);
        assert_eq!(gated.observed, 3);
        assert!(gated.reason.is_some());

        let complete = forecast(
            &window,
            &buckets,
            "executions",
            None,
            base_ms() + 8 * DAY_MS,
        );
        assert!(!complete.enabled);
        assert_eq!(complete.elapsed_fraction, 1.0);
    }

    #[test]
    fn dashboard_output_never_contains_environment_values() {
        let mut payload = payload();
        let mut environment = environment("proj-1", "env-1", "Development");
        environment.variables = vec![variable(
            "API_TOKEN",
            EnvironmentValueSourceRecord::Direct {
                value: "super-secret-value".into(),
            },
        )];
        payload.projects = vec![project("proj-1", "Checkout", vec![environment])];
        let dashboard =
            projects_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        let serialized = serde_json::to_string(&dashboard).expect("serialize");
        assert!(!serialized.contains("super-secret-value"));
    }

    #[test]
    fn missing_credential_reference_is_reported() {
        let mut payload = payload();
        let mut environment = environment("proj-1", "env-1", "Development");
        environment.variables = vec![variable(
            "API_TOKEN",
            EnvironmentValueSourceRecord::CredentialReference {
                credential_id: "cred-missing".into(),
                field_key: "token".into(),
            },
        )];
        payload.projects = vec![project("proj-1", "Checkout", vec![environment])];
        let dashboard =
            projects_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        assert!(
            dashboard
                .attention
                .iter()
                .any(|finding| finding.kind == "missing-credential-reference")
        );
    }

    fn field_definition(id: &str, field_type: &str, required: bool) -> LegacyFieldDefinition {
        LegacyFieldDefinition {
            id: id.into(),
            stable_key: id.into(),
            label: id.into(),
            description: None,
            field_type: field_type.into(),
            required,
            sensitive: false,
            repeatable: false,
            copyable: true,
            searchable_locally: true,
            show_in_preview: false,
            default_value: None,
            placeholder: None,
            validation_rules: None,
            select_options: None,
            environment_variable_name: None,
            copy_policy: "allowed".into(),
            reveal_policy: "allowed".into(),
            reauthentication_policy: "none".into(),
            export_policy: "masked".into(),
            sort_order: 0,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }
    }

    fn item(id: &str, title: &str) -> LegacyItem {
        LegacyItem {
            version: 1,
            id: id.into(),
            vault_id: "vault-test".into(),
            group_id: "grp-1".into(),
            folder_id: None,
            tag_ids: Vec::new(),
            template_id: "tmpl-1".into(),
            title: title.into(),
            slug: None,
            aliases: Vec::new(),
            subtitle: None,
            template_version: 1,
            template_values: Vec::new(),
            item_fields: Vec::new(),
            item_values: Vec::new(),
            archived_field_values: Vec::new(),
            notes: Vec::new(),
            tags: Vec::new(),
            favorite: false,
            environment: None,
            owner: None,
            purpose: None,
            production_sensitive: false,
            expires_at: None,
            rotation_interval_days: None,
            last_rotated_at: None,
            last_verified_at: None,
            related_item_ids: Vec::new(),
            attachment_ids: Vec::new(),
            copy_sequences: Vec::new(),
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
            archived_at: None,
            deleted_at: None,
        }
    }

    fn note(id: &str) -> LegacySecureNote {
        LegacySecureNote {
            version: 1,
            id: id.into(),
            vault_id: "vault-test".into(),
            credential_id: None,
            folder_id: None,
            title: format!("Note {id}"),
            content: "private note body".into(),
            content_format: "markdown".into(),
            sensitivity: "standard".into(),
            tag_ids: Vec::new(),
            pinned: false,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
            archived_at: None,
        }
    }

    #[test]
    fn sources_count_denied_only_and_keep_unattributed_separate() {
        let mut payload = payload();
        let mut cli_denied = execution("exec-1", "denied", &at(1, 0));
        cli_denied.request_source = "cli".into();
        let mut cli_done = execution("exec-2", "completed", &at(1, 1));
        cli_done.request_source = "cli".into();
        cli_done.delivered_variable_count = 5;
        let mut blank = execution("exec-3", "completed", &at(1, 2));
        blank.request_source = String::new();
        payload.executions = vec![cli_denied, cli_done, blank];
        let dashboard =
            credentials_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        let by_id = |id: &str| dashboard.sources.iter().find(|row| row.id == id);
        let cli = by_id("cli").expect("cli source");
        assert_eq!(cli.executions, 2);
        assert_eq!(cli.denied, 1);
        // The denied CLI execution and the completed CLI execution both
        // carry delivered counts (2 and 5 from the fixture) — the fixture
        // does not zero deliveries on denied records.
        assert_eq!(cli.deliveries, 7);
        let unattributed = by_id("unattributed").expect("unattributed source");
        assert_eq!(unattributed.executions, 1);
        assert_eq!(unattributed.denied, 0);
        assert_eq!(dashboard.overview.recorded_denied_attempts, 1);
    }

    #[test]
    fn coverage_reports_retention_earliest_and_window_flags() {
        let mut vault_payload = payload();
        vault_payload.executions = vec![execution("exec-1", "completed", &at(1, 0))];
        vault_payload.usage_events = vec![event(
            "evt-1",
            "credential-reveal",
            Some("cred-1"),
            &at(2, 0),
        )];
        let dashboard = credentials_dashboard(&vault_payload, &week(), base_ms() + 7 * DAY_MS)
            .expect("dashboard");
        assert_eq!(dashboard.coverage.retained_executions, 1);
        assert_eq!(dashboard.coverage.retained_events, 1);
        assert_eq!(
            dashboard.coverage.earliest_execution_at.as_deref(),
            Some(at(1, 0).as_str())
        );
        assert_eq!(
            dashboard.coverage.earliest_event_at.as_deref(),
            Some(at(2, 0).as_str())
        );
        assert!(!dashboard.coverage.executions_at_cap);
        assert!(!dashboard.coverage.events_at_cap);
        assert!(dashboard.coverage.window_start_covered);

        let mut capped_payload = payload();
        capped_payload.executions = (0..MAX_EXECUTION_RECORDS)
            .map(|index| execution(&format!("exec-{index}"), "completed", &at(3, 0)))
            .collect();
        let capped_dashboard =
            credentials_dashboard(&capped_payload, &week(), base_ms() + 7 * DAY_MS)
                .expect("dashboard");
        assert!(capped_dashboard.coverage.executions_at_cap);
        assert!(!capped_dashboard.coverage.window_start_covered);
    }

    #[test]
    fn projects_outcomes_success_and_failures_use_finished_denominator() {
        let mut payload = payload();
        payload.projects = vec![project(
            "proj-1",
            "Checkout",
            vec![environment("proj-1", "env-1", "Development")],
        )];
        let mut success = execution("exec-1", "completed", &at(1, 0));
        success.exit_code = Some(0);
        let mut child_exit = execution("exec-2", "completed", &at(1, 1));
        child_exit.exit_code = Some(3);
        child_exit.failure_classification = Some("child-exit".into());
        let denied = execution("exec-3", "denied", &at(1, 2));
        let running = execution("exec-4", "running", &at(1, 3));
        let mut unknown = execution("exec-5", "unknown", &at(1, 4));
        unknown.agent_id = Some("agent-a".into());
        payload.executions = vec![success, child_exit, denied, running, unknown];
        let dashboard =
            projects_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        assert_eq!(dashboard.overview.successful_executions, 1);
        assert_eq!(dashboard.overview.finished_executions, 3);
        assert_eq!(dashboard.overview.failed_executions, 2);
        assert_eq!(dashboard.overview.recorded_agent_identities, 1);
        assert_eq!(dashboard.overview.unattributed_executions, 4);
        let bucket = dashboard
            .outcome_series
            .buckets
            .iter()
            .find(|bucket| bucket.start == at(1, 0))
            .expect("day one bucket");
        assert_eq!(bucket.completed, 1);
        assert_eq!(bucket.failed, 1);
        assert_eq!(bucket.denied, 1);
        assert_eq!(bucket.active, 1);
        assert_eq!(bucket.other, 1);
        assert_eq!(
            dashboard
                .failure_classes
                .iter()
                .find(|row| row.id == "child-exit")
                .map(|row| row.count),
            Some(1)
        );
        assert_eq!(
            dashboard
                .failure_classes
                .iter()
                .find(|row| row.id == "denied")
                .map(|row| row.count),
            Some(1)
        );
        assert!(
            dashboard
                .policy_denials
                .iter()
                .any(|row| row.id == "project::proj-1" && row.denied == 1)
        );
        assert!(
            dashboard
                .policy_denials
                .iter()
                .any(|row| row.id == "agent::unattributed" && row.denied == 1)
        );
    }

    #[test]
    fn configuration_and_dependencies_merge_current_bindings_with_history() {
        let mut payload = payload();
        let mut referenced = item("cred-1", "API key");
        referenced.deleted_at = Some(at(2, 0));
        payload.items = vec![referenced];
        let mut environment = environment("proj-1", "env-1", "Development");
        environment.variables = vec![
            variable(
                "TOKEN",
                EnvironmentValueSourceRecord::CredentialReference {
                    credential_id: "cred-1".into(),
                    field_key: "token".into(),
                },
            ),
            variable(
                "MISSING",
                EnvironmentValueSourceRecord::CredentialReference {
                    credential_id: "cred-missing".into(),
                    field_key: "token".into(),
                },
            ),
            variable(
                "PLAIN",
                EnvironmentValueSourceRecord::Direct {
                    value: "direct-value".into(),
                },
            ),
        ];
        payload.projects = vec![project("proj-1", "Checkout", vec![environment])];
        let mut executed = execution("exec-1", "completed", &at(1, 0));
        executed.credential_references = vec![credential_ref("cred-1"), credential_ref("cred-1")];
        payload.executions = vec![executed];
        let dashboard =
            projects_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        let config = &dashboard.configurations[0];
        assert_eq!(config.configured_variables, 3);
        assert_eq!(config.credential_references, 2);
        assert_eq!(config.unresolved_references, 2);
        assert_eq!(config.linked_credentials, 2);
        assert_eq!(dashboard.overview.linked_credentials, 2);
        let edge = dashboard
            .dependencies
            .iter()
            .find(|edge| edge.credential_id == "cred-1")
            .expect("history edge");
        assert_eq!(edge.references, 2);
        assert_eq!(edge.executions, 1);
        assert_eq!(edge.credential_name, "Deleted credential");
        assert!(dashboard.dependencies.iter().any(|edge| {
            edge.credential_id == "cred-missing" && edge.references == 0 && edge.executions == 0
        }));
        let serialized = serde_json::to_string(&dashboard).expect("serialize");
        assert!(!serialized.contains("direct-value"));
    }

    fn rollup_payload() -> StructuredVaultPayload {
        let mut payload = payload();
        let mut expiring = item("cred-1", "Expiring");
        // now is day 7; expiry at day 10 is within 7 days.
        expiring.expires_at = Some(at(10, 0));
        expiring.folder_id = Some("folder-1".into());
        expiring.tag_ids = vec!["tag-1".into()];
        expiring.item_fields = vec![field_definition("token", "password", true)];
        expiring.rotation_interval_days = Some(90);
        let mut overdue = item("cred-2", "Overdue");
        overdue.expires_at = Some(at(-1, 0));
        overdue.rotation_interval_days = Some(30);
        overdue.last_rotated_at = Some(at(-40, 0));
        let mut deleted = item("cred-3", "Deleted");
        deleted.deleted_at = Some(at(1, 6));
        payload.items = vec![expiring, overdue, deleted];
        payload.groups = vec![LegacyGroup {
            id: "grp-1".into(),
            vault_id: "vault-test".into(),
            project_context_id: "ctx-1".into(),
            name: "Default".into(),
            slug: None,
            aliases: Vec::new(),
            description: None,
            icon: None,
            color_token: None,
            tags: Vec::new(),
            notes: Vec::new(),
            template: LegacyTemplate {
                id: "tmpl-1".into(),
                name: "Default".into(),
                version: 1,
                fields: vec![field_definition("username", "username", true)],
                created_at: BASE.into(),
                updated_at: BASE.into(),
            },
            sort_order: 0,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
            archived_at: None,
            deleted_at: None,
        }];
        payload.folders = vec![LegacyFolder {
            id: "folder-1".into(),
            vault_id: "vault-test".into(),
            parent_id: None,
            name: "Production".into(),
            description: None,
            icon: None,
            color: None,
            sort_order: 0,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }];
        payload.tag_definitions = vec![LegacyTagDefinition {
            id: "tag-1".into(),
            vault_id: "vault-test".into(),
            name: "work".into(),
            normalized_name: "work".into(),
            color: None,
            revision: 1,
            created_at: BASE.into(),
            updated_at: BASE.into(),
        }];
        let mut archived_note = note("note-2");
        archived_note.archived_at = Some(at(1, 0));
        payload.secure_notes = vec![note("note-1"), archived_note];
        payload.snapshots = Some(vec![
            serde_json::json!({ "item": {}, "createdAt": at(2, 0) }),
            serde_json::json!({ "note": {}, "createdAt": at(2, 1) }),
        ]);
        payload
    }

    #[test]
    fn credentials_rollup_covers_expiry_rotation_lifecycle_and_distributions() {
        let payload = rollup_payload();
        let dashboard =
            credentials_dashboard(&payload, &week(), base_ms() + 7 * DAY_MS).expect("dashboard");
        assert_eq!(dashboard.overview.total_secure_notes, 1);
        assert_eq!(dashboard.overview.total_credentials, 2);
        assert_eq!(dashboard.overview.no_recorded_usage, 2);
        // expiring_soon = expired + within 7 days + within 30 days.
        assert_eq!(dashboard.overview.expiring_soon, 2);
        assert_eq!(dashboard.overview.rotation_overdue, 1);
        assert_eq!(dashboard.expiry.expired, 1);
        assert_eq!(dashboard.expiry.within_7_days, 1);
        assert_eq!(dashboard.expiry.total, 2);
        assert_eq!(dashboard.rotation.overdue, 1);
        // The expiring credential rotates on a 90-day interval from its
        // creation at day 0, so at day 7 it is current. The overdue
        // credential is classified overdue via last_rotated_at.
        assert_eq!(dashboard.rotation.current, 1);
        assert_eq!(dashboard.rotation.due_soon, 0);
        assert_eq!(dashboard.rotation.total, 2);
        assert!(dashboard.rotation.interval_based);
        assert!(dashboard.lifecycle.include_deleted_history);
        assert!(dashboard.lifecycle.snapshot_bounded);
        let bucket = dashboard
            .lifecycle
            .buckets
            .iter()
            .find(|bucket| bucket.start == at(0, 0))
            .expect("first bucket");
        assert_eq!(bucket.created, 3);
        assert_eq!(bucket.deleted, 0);
        assert_eq!(bucket.updated, 0);
        let deleted_bucket = dashboard
            .lifecycle
            .buckets
            .iter()
            .find(|bucket| bucket.start == at(1, 0))
            .expect("delete bucket");
        assert_eq!(deleted_bucket.deleted, 1);
        let updated_bucket = dashboard
            .lifecycle
            .buckets
            .iter()
            .find(|bucket| bucket.start == at(2, 0))
            .expect("snapshot bucket");
        assert_eq!(updated_bucket.updated, 1);
        let group = |id: &str| {
            dashboard
                .distributions
                .iter()
                .find(|group| group.id == id)
                .expect("distribution group")
        };
        let field_types = group("field-types");
        assert_eq!(field_types.unit, "fields");
        // Template fields count once per active item (username x2), plus
        // cred-1's inline password field: 3 field instances total.
        assert_eq!(field_types.rows.iter().map(|row| row.count).sum::<u64>(), 3);
        assert_eq!(field_types.rows[0].total, 3);
        assert!(
            field_types
                .rows
                .iter()
                .any(|row| row.id == "username" && row.count == 2)
        );
        assert!(
            field_types
                .rows
                .iter()
                .any(|row| row.id == "password" && row.count == 1)
        );
        let folders = group("folders");
        assert!(
            folders
                .rows
                .iter()
                .any(|row| { row.id == "folder-1" && row.label == "Production" && row.count == 1 })
        );
        assert!(
            folders
                .rows
                .iter()
                .any(|row| { row.id == "unfiled" && row.label == "Unfiled" && row.count == 1 })
        );
        let tags = group("tags");
        assert_eq!(tags.unit, "associations");
        assert!(
            tags.rows
                .iter()
                .any(|row| { row.id == "tag-1" && row.label == "work" && row.count == 1 })
        );
    }
}
