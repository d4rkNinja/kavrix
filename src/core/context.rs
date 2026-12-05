//! Invocation-scoped application composition root.
//!
//! `AppContext` is immutable, injectable, and passed explicitly through the
//! dispatcher into services. Building it does not open databases, keychains,
//! sockets, files, child processes, or secret prompts; those capabilities stay
//! behind infrastructure ports and future feature services.

use std::sync::Arc;

use crate::core::contracts::{FeatureArea, FeatureService, ServiceRegistry};
use crate::core::lifecycle::{LifecycleContext, LifecyclePhase};
use crate::core::project_config::{ProjectConfigSource, UnavailableProjectConfig};
use crate::core::types::RuntimeEnvironment;
use crate::core::types::time::{Clock, SystemClock, Timestamp};

/// Non-secret configuration surface exposed to core lifecycle and feature
/// boundaries. Concrete configuration lives in `config` and implements this
/// inward trait; core never depends on that outer module.
pub trait NonSecretConfig: std::fmt::Debug + Send + Sync {
    /// Whether terminal color is disabled.
    fn no_color(&self) -> bool;
}

/// Redaction surface exposed across feature boundaries. Concrete masking
/// policy lives in `security` and implements this inward trait.
pub trait RedactionBoundary: std::fmt::Debug + Send + Sync {
    /// Fixed replacement text for sensitive display values.
    fn secret_mask(&self) -> &'static str;
}

#[derive(Debug)]
struct DefaultNonSecretConfig;

impl NonSecretConfig for DefaultNonSecretConfig {
    fn no_color(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct DefaultRedactionBoundary;

impl RedactionBoundary for DefaultRedactionBoundary {
    fn secret_mask(&self) -> &'static str {
        "[REDACTED]"
    }
}

/// Immutable composition root for one CLI invocation.
#[derive(Clone)]
pub struct AppContext {
    clock: Arc<dyn Clock>,
    services: ServiceRegistry,
    config: Arc<dyn NonSecretConfig>,
    project_config: Arc<dyn ProjectConfigSource>,
    redaction: Arc<dyn RedactionBoundary>,
    lifecycle: LifecycleContext,
    environment: RuntimeEnvironment,
}

impl AppContext {
    /// Starts an injectable context builder.
    #[must_use]
    pub fn builder() -> AppContextBuilder {
        AppContextBuilder::default()
    }

    /// Clock used for lifecycle and future audit boundaries.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Injectable feature service registry.
    #[must_use]
    pub fn services(&self) -> &ServiceRegistry {
        &self.services
    }

    /// Immutable non-secret configuration snapshot.
    #[must_use]
    pub fn config(&self) -> &Arc<dyn NonSecretConfig> {
        &self.config
    }

    /// Strict project-file configuration source.
    #[must_use]
    pub fn project_config(&self) -> &Arc<dyn ProjectConfigSource> {
        &self.project_config
    }

    /// Redaction policy selected for this invocation.
    #[must_use]
    pub fn redaction(&self) -> &Arc<dyn RedactionBoundary> {
        &self.redaction
    }

    /// Lifecycle snapshot captured after composition.
    #[must_use]
    pub fn lifecycle(&self) -> LifecycleContext {
        self.lifecycle
    }

    /// Immutable process/terminal environment snapshot.
    #[must_use]
    pub fn environment(&self) -> RuntimeEnvironment {
        self.environment
    }
}

impl std::fmt::Debug for AppContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppContext")
            .field("services", &self.services)
            .field("config", &self.config)
            .field("project_config", &self.project_config)
            .field("redaction", &self.redaction)
            .field("lifecycle", &self.lifecycle)
            .field("environment", &self.environment)
            .finish_non_exhaustive()
    }
}

/// Builder for explicit dependency injection. All objects remain invocation
/// scoped; there is no process-global mutable singleton.
#[derive(Default)]
pub struct AppContextBuilder {
    clock: Option<Arc<dyn Clock>>,
    services: Option<ServiceRegistry>,
    config: Option<Arc<dyn NonSecretConfig>>,
    project_config: Option<Arc<dyn ProjectConfigSource>>,
    redaction: Option<Arc<dyn RedactionBoundary>>,
    environment: Option<RuntimeEnvironment>,
}

impl AppContextBuilder {
    /// Injects a clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Injects a complete service registry.
    #[must_use]
    pub fn with_services(mut self, services: ServiceRegistry) -> Self {
        self.services = Some(services);
        self
    }

    /// Replaces one feature service in the registry being built.
    #[must_use]
    pub fn with_service(mut self, area: FeatureArea, service: Arc<dyn FeatureService>) -> Self {
        let registry = self
            .services
            .unwrap_or_else(ServiceRegistry::phase_one_deferred)
            .with_service(area, service);
        self.services = Some(registry);
        self
    }

    /// Injects immutable non-secret configuration.
    #[must_use]
    pub fn with_config(mut self, config: Arc<dyn NonSecretConfig>) -> Self {
        self.config = Some(config);
        self
    }

    /// Injects the strict project-file configuration source.
    #[must_use]
    pub fn with_project_config(mut self, config: Arc<dyn ProjectConfigSource>) -> Self {
        self.project_config = Some(config);
        self
    }

    /// Injects the redaction policy. Production callers should almost always
    /// keep the masked default.
    #[must_use]
    pub fn with_redaction_policy(mut self, redaction: Arc<dyn RedactionBoundary>) -> Self {
        self.redaction = Some(redaction);
        self
    }

    /// Injects a process/terminal environment snapshot captured by the
    /// presentation boundary.
    #[must_use]
    pub fn with_environment(mut self, environment: RuntimeEnvironment) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Builds an immutable ready context. Construction is intentionally cheap
    /// and lazy-friendly; no infrastructure object is opened here.
    #[must_use]
    pub fn build(self) -> AppContext {
        let clock = self
            .clock
            .unwrap_or_else(|| Arc::new(SystemClock) as Arc<dyn Clock>);
        let lifecycle = LifecycleContext::new(LifecyclePhase::Ready, Timestamp::new(clock.now()));
        AppContext {
            clock,
            services: self
                .services
                .unwrap_or_else(ServiceRegistry::phase_one_deferred),
            config: self
                .config
                .unwrap_or_else(|| Arc::new(DefaultNonSecretConfig) as Arc<dyn NonSecretConfig>),
            project_config: self.project_config.unwrap_or_else(|| {
                Arc::new(UnavailableProjectConfig) as Arc<dyn ProjectConfigSource>
            }),
            redaction: self.redaction.unwrap_or_else(|| {
                Arc::new(DefaultRedactionBoundary) as Arc<dyn RedactionBoundary>
            }),
            lifecycle,
            environment: self
                .environment
                .unwrap_or_else(RuntimeEnvironment::non_interactive),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::AppContext;
    use crate::core::lifecycle::LifecyclePhase;
    use crate::core::types::RuntimeEnvironment;
    use crate::core::types::time::Clock;

    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(42)
        }
    }

    #[test]
    fn context_is_injectable_and_invocation_scoped() {
        let first = AppContext::builder()
            .with_clock(Arc::new(FixedClock))
            .with_environment(RuntimeEnvironment::non_interactive())
            .build();
        let second = AppContext::builder().build();
        assert_eq!(first.lifecycle().phase(), LifecyclePhase::Ready);
        assert_eq!(
            first.lifecycle().entered_at().system_time(),
            UNIX_EPOCH + Duration::from_secs(42),
        );
        assert_eq!(second.environment(), RuntimeEnvironment::non_interactive());
    }
}
