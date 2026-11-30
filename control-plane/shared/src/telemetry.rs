//! Configuration telemetrie oCCAM - tracing + OTLP.
//!
//! SECURITY: Les logs ne doivent JAMAIS contenir de materiel cryptographique.
//! enclave_id = UUID opaque. Jamais MRENCLAVE, MRSIGNER, quote raw, cle.

use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Initialise la stack de telemetrie oCCAM.
///
/// - Logs structures JSON
/// - Filtrage par variable d'env `RUST_LOG` (defaut: `info`)
/// - Spans async-aware
///
/// # Panics
/// Panic si l'initialisation du subscriber echoue.
pub fn init_telemetry(service_name: &str) {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        // Defaut: info pour occam, warn pour les deps
        format!("warn,{service_name}=info,occam_shared=info")
            .parse()
            .expect("Invalid default log filter")
    });

    let json_layer = fmt::layer()
        .json()
        .with_target(true)
        .with_thread_ids(false)
        .with_thread_names(false)
        .with_file(false)
        .with_line_number(false)
        .flatten_event(true);

    tracing_subscriber::registry()
        .with(env_filter)
        .with(json_layer)
        .init();

    tracing::info!(
        service = service_name,
        version = env!("CARGO_PKG_VERSION"),
        "oCCAM telemetry initialized"
    );
}

/// Initialise la telemetrie en mode texte (pour le developpement local).
///
/// # Panics
/// Panic si l'initialisation du subscriber echoue.
pub fn init_telemetry_dev(service_name: &str) {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        format!("debug,{service_name}=debug,occam_shared=debug")
            .parse()
            .expect("Invalid default log filter")
    });

    let pretty_layer = fmt::layer()
        .pretty()
        .with_target(true)
        .with_thread_ids(false);

    tracing_subscriber::registry()
        .with(env_filter)
        .with(pretty_layer)
        .init();

    tracing::info!(
        service = service_name,
        version = env!("CARGO_PKG_VERSION"),
        "oCCAM telemetry initialized (dev mode)"
    );
}
