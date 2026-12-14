#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn run() -> Result<(), unimatrix_registry::Error> {
    use std::path::Path;
    use unimatrix_registry::{
        Error,
        storage::{Store, read_input},
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [
            "init",
            directory,
            "--policy",
            policy,
            "--quota-bytes",
            quota,
            "--max-packages",
            max,
        ] => {
            Store::init(
                Path::new(directory),
                &read_input(Path::new(policy), 65536)?,
                quota.parse().map_err(|_| Error("invalid_arguments"))?,
                max.parse().map_err(|_| Error("invalid_arguments"))?,
            )?;
            println!("{{\"storage\":\"initialised\",\"publication\":\"not_performed\"}}");
        }
        [
            "registration-policy",
            "activate",
            directory,
            "--policy",
            policy,
        ] => {
            Store::open(Path::new(directory))?
                .activate_registration(&read_input(Path::new(policy), 65536)?)?;
            println!("{{\"registration_policy\":\"activated\",\"publication\":\"not_performed\"}}");
        }
        ["policy", "activate", directory, "--policy", policy] => {
            let s = Store::open(Path::new(directory))?;
            let id = s.activate(&read_input(Path::new(policy), 65536)?)?;
            println!("{}", serde_json::json!({"active_policy":id}));
        }
        ["serve", directory, "--listen", address] => serve(directory, address, 30)?,
        [
            "serve",
            directory,
            "--listen",
            address,
            "--connection-seconds",
            seconds,
        ] => serve(
            directory,
            address,
            seconds.parse().map_err(|_| Error("invalid_arguments"))?,
        )?,
        ["--help"] => println!(
            "unimatrix-registry init DIRECTORY --policy POLICY --quota-bytes BYTES --max-packages COUNT\nunimatrix-registry registration-policy activate DIRECTORY --policy POLICY\nunimatrix-registry policy activate DIRECTORY --policy POLICY\nunimatrix-registry serve DIRECTORY --listen 127.0.0.1:8080 [--connection-seconds 1..30]"
        ),
        _ => return Err(Error("invalid_arguments")),
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn serve(directory: &str, address: &str, seconds: u64) -> Result<(), unimatrix_registry::Error> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(unimatrix_registry::http::serve(
        unimatrix_registry::storage::Store::open(std::path::Path::new(directory))?,
        address
            .parse()
            .map_err(|_| unimatrix_registry::Error("invalid_arguments"))?,
        seconds,
    ))
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    let result = run();
    #[cfg(not(target_os = "linux"))]
    let result: Result<(), unimatrix_registry::Error> =
        Err(unimatrix_registry::Error("unsupported_registry_platform"));
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", serde_json::json!({"error":e.0}));
            std::process::ExitCode::from(2)
        }
    }
}
