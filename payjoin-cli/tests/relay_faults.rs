//! payjoin-cli's receiver against the relay fault scenarios in
//! `payjoin_test_utils::relay_scenarios`.
//!
//! Set `PAYJOIN_CLI_UNDER_TEST` to a payjoin-cli binary to run the scenarios
//! against it instead of the one this crate builds. The binary needs the
//! `_manual-tls` feature for `--root-certificate`.
#[cfg(all(feature = "v2", feature = "_manual-tls"))]
mod relay_faults {
    use std::process::Stdio;

    use payjoin_test_utils::relay_scenarios::{self, ReceiverSetup};
    use payjoin_test_utils::{init_bitcoind_sender_receiver, init_tracing, BoxSendSyncError};
    use tempfile::TempDir;
    use tokio::process::{Child, Command};

    /// A running `payjoin-cli receive`, and what it needs, kept until the
    /// scenario ends. The process is killed on drop.
    struct Receiver {
        _child: Child,
        _bitcoind: payjoin_test_utils::bitcoind::BitcoinD,
        _dir: TempDir,
    }

    async fn start_receiver(setup: ReceiverSetup) -> Result<Receiver, BoxSendSyncError> {
        let dir = tempfile::tempdir()?;
        let (bitcoind, _, _) =
            init_bitcoind_sender_receiver(None, None).map_err(|e| e.to_string())?;
        let cert = dir.path().join("localhost.der");
        tokio::fs::write(&cert, &setup.cert_der).await?;
        let keys = dir.path().join("ohttp_keys");
        tokio::fs::write(&keys, &setup.ohttp_keys).await?;

        let cli = std::env::var("PAYJOIN_CLI_UNDER_TEST")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_payjoin-cli").to_string());
        let child = Command::new(cli)
            .arg("--root-certificate")
            .arg(&cert)
            .arg("--rpchost")
            .arg(format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket))
            .arg("--cookie-file")
            .arg(&bitcoind.params.cookie_file)
            .arg("--db-path")
            .arg(dir.path().join("receiver_db"))
            .arg("--ohttp-relays")
            .arg(setup.relays.join(","))
            .arg("receive")
            .arg("54321")
            .arg("--pj-directories")
            .arg(&setup.directory)
            .arg("--ohttp-keys")
            .arg(&keys)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Receiver { _child: child, _bitcoind: bitcoind, _dir: dir })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_survives_a_stalled_relay() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::relay_stalls_mid_session(start_receiver).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_returns_to_a_recovered_relay() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::failed_relay_recovers(start_receiver).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_waits_out_the_poll_hold() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::slow_relay_is_not_abandoned(start_receiver).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_keeps_a_session_on_one_relay() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::session_stays_on_one_relay(start_receiver).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_sessions_start_at_different_relays() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::sessions_spread_over_relays(start_receiver).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_avoids_a_relay_on_the_directory_host() -> Result<(), BoxSendSyncError> {
        init_tracing();
        relay_scenarios::relay_on_directory_host_is_not_used(start_receiver).await
    }
}
