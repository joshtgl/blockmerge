use std::path::PathBuf;
use std::sync::Arc;

use blockmerge::{
    config::load_config,
    generation::RefreshContext,
    output::{RefreshTrigger, refresh},
    schedule::{register_schedule, validate_runtime_config},
    state::load_state,
    status::StatusBoard,
    storage::resolve_storage_paths,
};
use clap::Parser;
use tokio::sync::Mutex;
use tokio_cron_scheduler::JobScheduler;

/// Blocklist merger application.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Path to the configuration file (default: blockmerge.toml)
    #[arg(
        long,
        default_value = "blockmerge.toml",
        env = "BLOCKMERGE_CONFIG_FILE"
    )]
    config: String,

    /// Run continuously using the configured [schedule]
    #[arg(long)]
    daemon: bool,

    /// Directory for the generated lists, instead of [output] directory
    #[arg(long, env = "BLOCKMERGE_OUTPUT_DIR")]
    output_dir: Option<PathBuf>,

    /// Path to the JSON refresh state file
    #[arg(long, env = "BLOCKMERGE_STATE_FILE")]
    state_file: Option<PathBuf>,

    /// Directory where cached source bodies are stored
    #[arg(long, env = "BLOCKMERGE_CACHE_DIR")]
    cache_dir: Option<PathBuf>,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.daemon {
        run_daemon(args).await
    } else {
        run_once(args).await
    }
}

async fn run_once(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    println!("Loading configuration from {}...", args.config);
    let config = load_config(&args.config)?;
    config.log_country_rules();
    if config.api.is_some() {
        println!("Ignoring [api], which only applies with --daemon.");
    }
    let output_dir = args
        .output_dir
        .unwrap_or_else(|| config.output.directory.clone());
    let storage = resolve_storage_paths(args.state_file, args.cache_dir)?;
    let state = load_state(&storage.state_file)?;
    let mut context = RefreshContext::new(config.resilience_policy()?, state, storage.cache_dir);
    let client = build_client()?;

    refresh(
        &client,
        &config,
        &output_dir,
        &mut context,
        &storage.state_file,
        RefreshTrigger::Schedule,
    )
    .await?;
    println!("State saved to {}", storage.state_file.display());
    Ok(())
}

async fn run_daemon(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    println!("Loading configuration from {}...", args.config);
    let config = load_config(&args.config)?;
    validate_runtime_config(&config)?;
    config.log_country_rules();
    let schedule = config.schedule_config()?.clone();
    let storage = resolve_storage_paths(args.state_file, args.cache_dir)?;
    let state = load_state(&storage.state_file)?;

    let context = RefreshContext::new(config.resilience_policy()?, state, storage.cache_dir);
    let status = Arc::new(StatusBoard::new(&context));
    let shared_config = Arc::new(config);
    let shared_client = Arc::new(build_client()?);
    let state_file = Arc::new(storage.state_file);
    let output_dir = Arc::new(
        args.output_dir
            .unwrap_or_else(|| shared_config.output.directory.clone()),
    );

    // Before the first refresh, so that an address that is taken is noticed at once and files from
    // an earlier run are served meanwhile.
    #[cfg(feature = "api")]
    let _api = blockmerge::api::start(
        Arc::clone(&shared_config),
        &output_dir,
        &context.cache_dir,
        Arc::clone(&status),
    )?;
    let refresh_context = Arc::new(Mutex::new(context));

    if schedule.run_on_startup {
        run_refresh(
            shared_client.as_ref(),
            shared_config.as_ref(),
            output_dir.as_ref(),
            refresh_context.as_ref(),
            status.as_ref(),
            state_file.as_ref(),
            RefreshTrigger::Schedule,
        )
        .await?;
    }

    let mut scheduler = JobScheduler::new().await?;
    let mut schedules = vec![(schedule, RefreshTrigger::Schedule)];
    if shared_config.uses_dns() {
        schedules.push((shared_config.dns.schedule(), RefreshTrigger::Dns));
    }
    for (schedule, trigger) in schedules {
        let shared_client = Arc::clone(&shared_client);
        let shared_config = Arc::clone(&shared_config);
        let output_dir = Arc::clone(&output_dir);
        let refresh_context = Arc::clone(&refresh_context);
        let status = Arc::clone(&status);
        let state_file = Arc::clone(&state_file);
        register_schedule(&scheduler, schedule, move || {
            let client = Arc::clone(&shared_client);
            let config = Arc::clone(&shared_config);
            let output_dir = Arc::clone(&output_dir);
            let refresh_context = Arc::clone(&refresh_context);
            let status = Arc::clone(&status);
            let state_file = Arc::clone(&state_file);
            async move {
                if let Err(error) = run_refresh(
                    &client,
                    &config,
                    &output_dir,
                    &refresh_context,
                    &status,
                    &state_file,
                    trigger,
                )
                .await
                {
                    eprintln!("Scheduled refresh failed: {error}");
                }
            }
        })
        .await?;
    }
    scheduler.start().await?;

    println!("Daemon started; waiting for scheduled refreshes.");
    wait_for_shutdown().await?;
    println!("Shutting down daemon...");
    scheduler.shutdown().await?;
    Ok(())
}

fn build_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(Into::into)
}

async fn run_refresh(
    client: &reqwest::Client,
    config: &blockmerge::config::Config,
    output_dir: &std::path::Path,
    refresh_context: &Mutex<RefreshContext>,
    status: &StatusBoard,
    state_file: &std::path::Path,
    trigger: RefreshTrigger,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut context = refresh_context.lock().await;
    status.started();
    let result = refresh(
        client,
        config,
        output_dir,
        &mut context,
        state_file,
        trigger,
    )
    .await;
    status.finished(trigger, &result, &context);
    result.map(|_| ())
}

#[cfg(unix)]
async fn wait_for_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    tokio::signal::ctrl_c().await.map_err(Into::into)
}
