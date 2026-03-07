use std::path::PathBuf;

use clap::Parser;
use mesh::KeyPair;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Subcommand)]
enum Commands {
    Run {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(short, long, default_value = "info")]
        log_level: String,
    },
    Peers {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    Keygen,
}

#[test]
fn test_cli_parse_config_arg() {
    let cli = Cli::try_parse_from(["mesh", "run", "-c", "/etc/mesh/config.json"]);
    assert!(cli.is_ok());
    if let Commands::Run { config, .. } = cli.unwrap().command {
        assert_eq!(config, PathBuf::from("/etc/mesh/config.json"));
    } else {
        panic!("Expected Run command");
    }
}

#[test]
fn test_cli_default_log_level() {
    let cli = Cli::try_parse_from(["mesh", "run", "-c", "/tmp/test.json"]);
    if let Commands::Run { log_level, .. } = cli.unwrap().command {
        assert_eq!(log_level, "info");
    }
}

#[test]
fn test_keygen_output_format() {
    let keypair = KeyPair::generate();
    let (private_key, public_key) = keypair.to_base64();

    assert!(!private_key.is_empty());
    assert!(!public_key.is_empty());
    assert_ne!(private_key, public_key);
}

#[test]
fn test_keygen_keys_valid() {
    let keypair = KeyPair::generate();
    let (private_key, _) = keypair.to_base64();

    let recovered = KeyPair::from_base64(&private_key).unwrap();
    let (recovered_private, _recovered_public) = recovered.to_base64();

    assert_eq!(private_key, recovered_private);
    assert_eq!(keypair.public.to_bytes(), recovered.public.to_bytes());
}

#[test]
fn test_cli_parse_peers_config_arg() {
    let cli = Cli::try_parse_from(["mesh", "peers", "-c", "/etc/mesh/config.json"]);
    assert!(cli.is_ok());
    if let Commands::Peers { config, socket } = cli.unwrap().command {
        assert_eq!(config, Some(PathBuf::from("/etc/mesh/config.json")));
        assert_eq!(socket, None);
    } else {
        panic!("Expected Peers command");
    }
}

#[test]
fn test_cli_parse_peers_socket_arg() {
    let cli = Cli::try_parse_from(["mesh", "peers", "--socket", "/tmp/custom-mesh.sock"]);
    assert!(cli.is_ok());
    if let Commands::Peers { config, socket } = cli.unwrap().command {
        assert_eq!(config, None);
        assert_eq!(socket, Some(PathBuf::from("/tmp/custom-mesh.sock")));
    } else {
        panic!("Expected Peers command");
    }
}
