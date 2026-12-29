//! Standalone CLI runner for `TestLabServer` used by Playwright Brave E2E tests (`P1-T35`, `C5-024`).

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

use vortex_test_lab::TestLabServer;

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    bind_addr: String,
    h2: bool,
}

fn parse_cli_args<I, S>(
    args: I,
    env_bind: Option<String>,
    env_h2: Option<String>,
) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut bind_addr = env_bind.unwrap_or_else(|| "127.0.0.1:0".to_owned());
    let mut h2 = env_h2.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "--h2" => h2 = true,
            "--bind" => {
                let Some(val) = iter.next() else {
                    return Err("missing value for --bind <addr>".to_owned());
                };
                val.as_ref().clone_into(&mut bind_addr);
            }
            other if other.starts_with("--bind=") => {
                other
                    .trim_start_matches("--bind=")
                    .clone_into(&mut bind_addr);
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (expected --bind <addr> | --h2)"
                ));
            }
        }
    }
    Ok(CliOptions { bind_addr, h2 })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let opts = match parse_cli_args(
        std::env::args().skip(1),
        std::env::var("TEST_LAB_BIND").ok(),
        std::env::var("TEST_LAB_H2").ok(),
    ) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "vortex-test-lab: {msg}");
            return ExitCode::from(2);
        }
    };

    let server_res = if opts.h2 {
        TestLabServer::spawn_h2_at(&opts.bind_addr).await
    } else {
        TestLabServer::spawn_at(&opts.bind_addr).await
    };
    let server = match server_res {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "failed to bind TestLabServer on {}: {err}",
                opts.bind_addr
            );
            return ExitCode::from(1);
        }
    };

    {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "READY {}", server.base_url());
        let _ = out.flush();
    }

    wait_for_shutdown_signal().await;
    server.shutdown_gracefully().await;
    ExitCode::SUCCESS
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_bind_h2_env_and_unknown_flags() {
        let def = parse_cli_args([] as [&str; 0], None, None).unwrap();
        assert_eq!(
            def,
            CliOptions {
                bind_addr: "127.0.0.1:0".to_owned(),
                h2: false,
            }
        );

        let from_env = parse_cli_args(
            [] as [&str; 0],
            Some("127.0.0.1:41234".to_owned()),
            Some("1".to_owned()),
        )
        .unwrap();
        assert_eq!(
            from_env,
            CliOptions {
                bind_addr: "127.0.0.1:41234".to_owned(),
                h2: true,
            }
        );

        let cli = parse_cli_args(["--bind", "127.0.0.1:9001", "--h2"], None, None).unwrap();
        assert_eq!(cli.bind_addr, "127.0.0.1:9001");
        assert!(cli.h2);

        let eq = parse_cli_args(["--bind=127.0.0.1:9002"], None, None).unwrap();
        assert_eq!(eq.bind_addr, "127.0.0.1:9002");

        assert!(parse_cli_args(["--bind"], None, None).is_err());
        assert!(parse_cli_args(["--bogus"], None, None).is_err());
    }
}
