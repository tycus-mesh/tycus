//! `tycus-push`: zero-metadata APNs push notification relay (`spec/push.md`).

use anyhow::Result;
use clap::Parser as _;
use push_relay::config::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => push_relay::run_server(args).await,
    }
}
