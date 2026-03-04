use clap::Parser;
use mesh::cli::{Cli, Command};
use std::net::SocketAddr;

#[test]
fn daemon_args_peers_parses_comma_separated_with_bracketed_ipv6() {
    let cli = Cli::try_parse_from([
        "mesh",
        "daemon",
        "--peers",
        "159.75.182.249:30003,[2402:4e00:1013:e500::1]:30003",
    ])
    .unwrap();

    let Some(Command::Daemon(args)) = cli.command else {
        panic!("expected daemon command");
    };

    assert_eq!(args.peers.len(), 2);
    assert_eq!(
        args.peers[0],
        "159.75.182.249:30003".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        args.peers[1],
        "[2402:4e00:1013:e500::1]:30003"
            .parse::<SocketAddr>()
            .unwrap()
    );
}
