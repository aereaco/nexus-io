fn print_cli_help() {
    println!("Nexus-IO Sovereign Microkernel ({})", nexus_io::runtime::CapabilityRegistry::active_profile());
    println!();
    println!("USAGE:");
    println!("  nexus <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!("  node init           Generate per-node local secret identity + public descriptor");
    println!("  node start          Start a Nexus-IO fabric node daemon (mesh RPC + signed /api/v1)");
    println!("  node join           Enroll & join a new node into an existing cluster (/api/v1/cluster/join)");
    println!("  node capabilities   Query a daemon's live signed capabilities via /api/v1");
    println!("  operator init       Generate per-operator secret keypair + public descriptor (--sig-alg)");
    println!("  signer init         Generate scoped artifact-signer secret keypair + public descriptor");
    println!("  cluster init        Generate public-only signed cluster.json from public descriptors");
    println!("  cluster members     List active OpenRaft cluster members (/api/v1/cluster/members)");
    println!("  cluster drain       Drain a node and evacuate active deployments via /api/v1/cluster/drain");
    println!("  status              Alias for `mesh status` (live quorum, nodes, and active cells)");
    println!("  mesh status         Query live mesh quorum, nodes, and active cells via /api/v1");
    println!("  join                Alias for `node join`");
    println!("  db query|status     Execute SurrealQL or inspect Nexus-DB status via /api/v1/db/*");
    println!("  devices             List/advertise physical peripherals or manage leases (/api/v1/devices/*)");
    println!("  storage put|get|ls  Store, fetch, or list content-addressed objects via /api/v1/storage/*");
    println!("  compute pool|infer  Inspect compute pool capacity or submit inference jobs");
    println!("  keys list|revoke    List or revoke enrolled principals via /api/v1/keys");
    println!("  deploy              Deploy a Cell (wasm|container|vm) via daemon /api/v1");
    println!("  inspect             Alias for `cell inspect`");
    println!("  cell inspect        Inspect a live Cell across the mesh via /api/v1");
    println!("  cell terminate      Terminate a Cell and reclaim capacity via /api/v1");
    println!("  cell migrate        Migrate a live Cell to another node via /api/v1");
    println!("  backup export|restore Export or fail-closed restore a PQ-signed NXBKUP01 archive");
    println!("  restore             Alias for `backup restore`");
    println!("  service install     Generate systemd, launchd, or Windows Service installation config");
    println!("  completions <shell> Generate shell completions (bash, zsh, fish, powershell)");
    println!("  mcp serve|init-config Run native MCP 2025-03-26 server (--stdio|--http) or generate IDE config");
    println!("  lsp                 Run unified LSP 3.17 language server (nexus.toml, SurrealQL, Nexus-UX HTML)");
    println!("  economy             Query balances, ledger, disputes, attestations, or settle an epoch");
    println!("  start, serve        Start declarative manifest gateway");
    println!("  check               Validate a manifest without starting");
    println!("  init                Scaffold a declarative nexus.toml manifest");
    println!("  install             Resolve, verify, and pin a package");
    #[cfg(feature = "ops-shell")]
    println!("  shell               Start interactive Nexus Nushell REPL");
    println!("  version             Print Nexus-IO binary version and compiled profile");
    println!("  help                Print this command reference");
    println!();
    println!("GLOBAL CLIENT OPTIONS (for /api/v1 commands):");
    println!("  --api <URL>                 Daemon API base URL (default: http://127.0.0.1:8101)");
    println!("  -k, --operator-key <PATH>   Operator secret key JSON (or NEXUS_OPERATOR_KEY env var)");
    println!("  --tls-ca <PATH>             PEM CA/cert bundle for HTTPS/TLS verification (or NEXUS_TLS_CA)");
    println!();
    println!("OPTIONS:");
    println!("  -m, --manifest <PATH>   Path to AppManifest (.toml, .json, or .yaml)");
    println!("  --gui                   Launch native desktop WebView alongside the declared gateway");
    println!();
    println!("COMPILED FEATURES:");
    println!(
        "  serve-web={}  serve-proxy={}  runtime-wasm={}  db-graphql={}  db-pgwire={}  db-mysqlwire={}  ops-shell={}",
        cfg!(feature = "serve-web"),
        cfg!(feature = "serve-proxy"),
        cfg!(feature = "runtime-wasm"),
        cfg!(feature = "db-graphql"),
        cfg!(feature = "db-pgwire"),
        cfg!(feature = "db-mysqlwire"),
        cfg!(feature = "ops-shell"),
    );
    println!();
    println!("NOTE:");
    println!("  Running `nexus` with no arguments never starts a web server or serves local folders.");
    println!("  Declare enabled services explicitly in nexus.toml and run: nexus start -m nexus.toml");
}

fn parse_flag_value(args: &[String], short: &str, long: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if (!short.is_empty() && args[i] == short) || args[i] == long {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{}=", long)) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn load_cli_operator_key(
    args: &[String],
) -> Result<nexus_io::security::OperatorLocalIdentity, Box<dyn std::error::Error>> {
    let path = parse_flag_value(args, "-k", "--operator-key")
        .or_else(|| std::env::var("NEXUS_OPERATOR_KEY").ok())
        .ok_or_else(|| {
            "Missing --operator-key <op.key.json> (or NEXUS_OPERATOR_KEY env var) required for signed /api/v1 requests"
        })?;
    let raw = std::fs::read(&path)?;
    let op: nexus_io::security::OperatorLocalIdentity = serde_json::from_slice(&raw)?;
    Ok(op)
}

fn load_cli_tls_config(
    args: &[String],
) -> Result<Option<nexus_io::daemon::client::DaemonTlsClientConfig>, Box<dyn std::error::Error>> {
    let ca_path = parse_flag_value(args, "", "--tls-ca")
        .or_else(|| std::env::var("NEXUS_TLS_CA").ok());
    let Some(path) = ca_path else {
        return Ok(None);
    };
    let ca_cert_pem = std::fs::read(&path)?;
    Ok(Some(nexus_io::daemon::client::DaemonTlsClientConfig {
        ca_cert_pem,
        server_name: parse_flag_value(args, "", "--tls-server-name"),
    }))
}

fn cli_api_json_signed(
    method: &str,
    api: &str,
    path_and_query: &str,
    body: Option<&serde_json::Value>,
    op: &nexus_io::security::OperatorLocalIdentity,
    args: &[String],
) -> Result<(u16, serde_json::Value), Box<dyn std::error::Error>> {
    let tls = load_cli_tls_config(args)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let res = rt.block_on(nexus_io::daemon::client::daemon_api_json_signed_with_alg_tls(
        method,
        api,
        path_and_query,
        body,
        op.sig_alg,
        &op.key_id,
        &op.ed25519_privkey,
        tls.as_ref(),
    ))?;
    Ok(res)
}

fn cli_api_bytes_signed(
    method: &str,
    api: &str,
    path_and_query: &str,
    content_type: Option<&str>,
    body: &[u8],
    extra_headers: &[(String, String)],
    op: &nexus_io::security::OperatorLocalIdentity,
    args: &[String],
) -> Result<(u16, Vec<(String, String)>, bytes::Bytes), Box<dyn std::error::Error>> {
    let tls = load_cli_tls_config(args)?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let res = rt.block_on(
        nexus_io::daemon::client::daemon_api_bytes_signed_with_alg_tls(
            method,
            api,
            path_and_query,
            content_type,
            body,
            extra_headers,
            op.sig_alg,
            &op.key_id,
            &op.ed25519_privkey,
            tls.as_ref(),
        ),
    )?;
    Ok(res)
}

fn derive_default_raft_addr(mesh_addr: &str) -> Result<String, Box<dyn std::error::Error>> {
    let (host, port_s) = mesh_addr
        .rsplit_once(':')
        .ok_or_else(|| format!("Invalid mesh_addr '{}' (expected host:port)", mesh_addr))?;
    let port: u16 = port_s.parse()?;
    let raft_port = port
        .checked_add(1000)
        .ok_or_else(|| format!("mesh_addr port {} + 1000 overflows u16; pass --raft-addr explicitly", port))?;
    Ok(format!("{}:{}", host, raft_port))
}

fn run_node_join_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let api = parse_flag_value(args, "", "--api")
        .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
    let op = load_cli_operator_key(args)?;
    let pub_path = parse_flag_value(args, "", "--node-pub").unwrap_or_else(|| {
        eprintln!("Usage: nexus node join --api <url> --operator-key <admin.key.json> --node-pub <node.pub.json> --raft-id <u64> [--raft-addr <ip:port>] [--promote-voter] [--tls-ca <ca.pem>]");
        std::process::exit(2);
    });
    let raft_node_id: u64 = parse_flag_value(args, "", "--raft-id")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            eprintln!("Missing or invalid --raft-id <u64> (must be unique in the cluster)");
            std::process::exit(2);
        });
    let node_pub: nexus_io::security::NodePublicDescriptor =
        serde_json::from_slice(&std::fs::read(&pub_path)?)?;
    let raft_addr = match parse_flag_value(args, "", "--raft-addr") {
        Some(a) => a,
        None => derive_default_raft_addr(&node_pub.mesh_addr)?,
    };
    let promote_voter = args.iter().any(|a| a == "--promote-voter");
    let overlay_wg_pubkey = parse_flag_value(args, "", "--overlay-wg-pubkey");
    let overlay_ipv4 = parse_flag_value(args, "", "--overlay-ipv4");
    let overlay_ipv6 = parse_flag_value(args, "", "--overlay-ipv6");
    let pq_kem_pubkey_b64 = parse_flag_value(args, "", "--pq-kem-pubkey");
    let overlay_wg_endpoint = parse_flag_value(args, "", "--overlay-endpoint");
    let body = serde_json::json!({
        "node_id": node_pub.node_id,
        "identity_id": node_pub.identity_id,
        "raft_node_id": raft_node_id,
        "mesh_addr": node_pub.mesh_addr,
        "raft_addr": raft_addr,
        "api_addr": node_pub.api_addr,
        "ed25519_pubkey": node_pub.ed25519_pubkey,
        "iroh_endpoint_id": serde_json::Value::Null,
        "promote_voter": promote_voter,
        "overlay_wg_pubkey": overlay_wg_pubkey,
        "overlay_ipv4": overlay_ipv4,
        "overlay_ipv6": overlay_ipv6,
        "pq_kem_pubkey_b64": pq_kem_pubkey_b64,
        "overlay_wg_endpoint": overlay_wg_endpoint,
    });
    let (status, json) =
        cli_api_json_signed("POST", &api, "/api/v1/cluster/join", Some(&body), &op, args)?;
    println!("{}", serde_json::to_string_pretty(&json)?);
    if status != 200 {
        std::process::exit(1);
    }
    Ok(())
}

fn scaffold_manifest_toml(preset: &str) -> &'static str {
    match preset {
        "erp" | "web" => r#"api_version = "nexus.io/v1"
kind = "Application"

[metadata]
name = "aerea-nexus"
version = "0.1.0"

[gateway]
bind = "127.0.0.1:8443"

[gateway.services]
rpc = true
cells = true
s3 = true

[gateway.web]
enabled = true
root = "./site"
dist = "./dist"
spa_fallback = true
coop = "same-origin"
coep = "credentialless"
"#,
        "api" => r#"api_version = "nexus.io/v1"
kind = "Application"

[metadata]
name = "nexus-api"
version = "0.1.0"

[gateway]
bind = "127.0.0.1:8443"

[gateway.services]
rpc = true
cells = true
s3 = true
"#,
        _ => r#"api_version = "nexus.io/v1"
kind = "Application"

[metadata]
name = "nexus-node"
version = "0.1.0"

[gateway]
bind = "127.0.0.1:8443"

[gateway.services]
rpc = false
cells = false
s3 = false
"#,
    }
}

fn load_gateway_from_manifest(
    manifest_path: &std::path::Path,
) -> Result<(nexus_io::compute::manifest::AppManifest, nexus_io::ux::GatewayConfig), Box<dyn std::error::Error>> {
    let manifest = nexus_io::compute::manifest::AppManifest::from_file(manifest_path)?;
    manifest.validate()?;
    let manifest_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let gw_cfg = manifest.compile_gateway_config(manifest_dir)?;
    Ok((manifest, gw_cfg))
}

#[cfg(feature = "ops-shell")]
fn is_known_cli_subcommand(arg: &str) -> bool {
    matches!(
        arg,
        "help"
            | "-h"
            | "--help"
            | "version"
            | "-V"
            | "--version"
            | "init"
            | "check"
            | "start"
            | "serve"
            | "install"
            | "operator"
            | "signer"
            | "cluster"
            | "node"
            | "join"
            | "status"
            | "devices"
            | "inspect"
            | "restore"
            | "mesh"
            | "keys"
            | "deploy"
            | "cell"
            | "storage"
            | "db"
            | "compute"
            | "plugin"
            | "plugins"
            | "economy"
            | "backup"
            | "service"
            | "completions"
            | "mcp"
            | "lsp"
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    #[cfg(feature = "ops-shell")]
    {
        if args.len() <= 1 {
            return run_ops_shell_main(args);
        }
        if args[1] == "shell" {
            let mut forwarded = vec![args[0].clone()];
            forwarded.extend(args[2..].iter().cloned());
            return run_ops_shell_main(forwarded);
        }
        if !is_known_cli_subcommand(args[1].as_str()) {
            return run_ops_shell_main(args);
        }
    }

    run_cli_main(args)
}

fn run_cli_main(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    use nexus_io::{db, storage, ux};
    use std::path::PathBuf;
    use std::sync::Arc;

    if args.len() <= 1 || matches!(args[1].as_str(), "help" | "-h" | "--help") {
        print_cli_help();
        return Ok(());
    }
    if matches!(args[1].as_str(), "version" | "-V" | "--version") {
        println!(
            "nexus {} ({})",
            env!("CARGO_PKG_VERSION"),
            nexus_io::runtime::CapabilityRegistry::active_profile()
        );
        return Ok(());
    }

    let subcmd = args[1].as_str();
    match subcmd {
        "init" => {
            let preset = parse_flag_value(&args[2..], "-p", "--preset").unwrap_or_else(|| "api".to_string());
            let target = args[2..]
                .iter()
                .find(|a| !a.starts_with('-') && *a != &preset)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("nexus.toml"));
            if target.exists() {
                eprintln!("❌ Refusing to overwrite existing manifest '{}'", target.display());
                std::process::exit(1);
            }
            std::fs::write(&target, scaffold_manifest_toml(&preset))?;
            println!("✅ Created declarative manifest '{}' (preset: {})", target.display(), preset);
            println!("   Run: nexus start -m {}", target.display());
            return Ok(());
        }
        "check" => {
            let Some(mpath) = parse_flag_value(&args[2..], "-m", "--manifest") else {
                eprintln!("❌ Missing required --manifest <PATH> (e.g. nexus check -m nexus.toml)");
                std::process::exit(2);
            };
            let (manifest, cfg) = load_gateway_from_manifest(std::path::Path::new(&mpath))?;
            println!("✅ Manifest '{}' ({}) is valid", manifest.metadata.name, mpath);
            println!(
                "   Services: rpc={} cells={} s3={} web={} proxy={} metrics={}",
                cfg.enable_rpc, cfg.enable_cells, cfg.enable_s3, cfg.enable_web, cfg.enable_proxy, cfg.enable_metrics
            );
            return Ok(());
        }
        "start" | "serve" | "--gui" => {
            let launch_gui = args.contains(&"--gui".to_string())
                || std::env::var("NEXUS_GUI").as_deref() == Ok("1");
            let Some(mpath) = parse_flag_value(&args[1..], "-m", "--manifest") else {
                eprintln!("❌ `nexus {}` requires an explicit manifest: nexus start -m nexus.toml", subcmd);
                eprintln!("   (Run `nexus init --preset erp` to generate one.)");
                std::process::exit(2);
            };
            let (manifest, gw_cfg) = load_gateway_from_manifest(std::path::Path::new(&mpath))?;
            println!(
                "🚀 Nexus-IO '{}' ({}) loading declared manifest '{}'",
                manifest.metadata.name,
                nexus_io::runtime::CapabilityRegistry::active_profile(),
                mpath
            );

            if launch_gui {
                let mut cfg = ux::native_gui::NativeWindowConfig::default();
                if let Ok(url) = std::env::var("NEXUS_GUI_URL") {
                    cfg.url = url;
                }
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .build()
                        .expect("tokio runtime for GUI gateway");
                    rt.block_on(async {
                        let db = Arc::new(db::Database::init().await);
                        let bridge = Arc::new(
                            storage::BlobBridge::new(db.clone())
                                .await
                                .expect("Failed to init storage bridge"),
                        );
                        let gw = ux::UxGateway::new(db, bridge, gw_cfg);
                        let _ = gw.start().await;
                    });
                });
                ux::native_gui::launch_native_window(cfg)?;
                return Ok(());
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let db = Arc::new(db::Database::init().await);
                let bridge = Arc::new(
                    storage::BlobBridge::new(db.clone())
                        .await
                        .expect("Failed to init storage bridge"),
                );
                let gw = ux::UxGateway::new(db, bridge, gw_cfg);
                gw.start().await
            })?;
            return Ok(());
        }
        "install" => {
            let Some(pkg_ref) = args.get(2).cloned() else {
                eprintln!("❌ Usage: nexus install <github:owner/repo@ref | oci://host/repo:tag | ns/pkg@ver> [--blake3 <hex>]");
                std::process::exit(2);
            };
            let expected_b3 = parse_flag_value(&args[3..], "-b", "--blake3");
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let lock = rt.block_on(async {
                let db = Arc::new(db::Database::init().await);
                let bridge = Arc::new(
                    storage::BlobBridge::new(db.clone())
                        .await
                        .expect("Failed to init storage bridge"),
                );
                let reg = nexus_io::registry::NexusRegistry::new(db, bridge);
                reg.install_package(&pkg_ref, expected_b3.as_deref()).await
            })?;
            println!(
                "✅ Installed {}/{}@{} (pinned blake3:{}, {} bytes)",
                lock.namespace, lock.package, lock.version, lock.pinned_blake3, lock.size_bytes
            );
            return Ok(());
        }
        "operator" => {
            if args.get(2).map(|s| s.as_str()) != Some("init") {
                eprintln!("Usage: nexus operator init --id <key-id> --role <read_only|deployer|cluster_admin> --out <op.key.json> [--pub-out <op.pub.json>] [--org <org>] [--sig-alg <ed25519|ml-dsa-65|ml-dsa-87|composite-ml-dsa-65-ed25519>]");
                std::process::exit(2);
            }
            let key_id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                eprintln!("Missing required --id <key-id>");
                std::process::exit(2);
            });
            let role_raw = parse_flag_value(&args[3..], "", "--role")
                .unwrap_or_else(|| "deployer".to_string());
            let role = nexus_io::security::OperatorRole::parse(&role_raw)?;
            let org = parse_flag_value(&args[3..], "", "--org")
                .unwrap_or_else(|| "org-nexus".to_string());
            let sig_alg = parse_flag_value(&args[3..], "", "--sig-alg")
                .map(|s| nexus_io::security::crypto::SignatureAlgorithm::parse(&s))
                .transpose()?
                .unwrap_or(nexus_io::security::crypto::SignatureAlgorithm::Ed25519);
            let key_out = parse_flag_value(&args[3..], "-o", "--out").unwrap_or_else(|| {
                eprintln!("Missing required --out <op.key.json>");
                std::process::exit(2);
            });
            let pub_out = parse_flag_value(&args[3..], "", "--pub-out");
            let (_, pub_desc) = nexus_io::security::init_operator_identity_with_alg(
                std::path::Path::new(&key_out),
                pub_out.as_deref().map(std::path::Path::new),
                &key_id,
                &org,
                role,
                sig_alg,
            )?;
            println!(
                "Initialized operator '{}' (role={:?}, sig_alg={}) -> secret={} pub={}",
                pub_desc.key_id,
                pub_desc.role,
                pub_desc.sig_alg.as_str(),
                key_out,
                pub_out.as_deref().unwrap_or("(none)")
            );
            return Ok(());
        }
        "signer" => {
            if args.get(2).map(|s| s.as_str()) != Some("init") {
                eprintln!("Usage: nexus signer init --id <key-id> --orgs <org1,...> --types <type1,...> --out <signer.key.json> [--pub-out <signer.pub.json>] [--org <org>]");
                std::process::exit(2);
            }
            let key_id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                eprintln!("Missing required --id <key-id>");
                std::process::exit(2);
            });
            let org = parse_flag_value(&args[3..], "", "--org")
                .unwrap_or_else(|| "org-nexus".to_string());
            let allowed_orgs = parse_flag_value(&args[3..], "", "--orgs")
                .unwrap_or_else(|| org.clone())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let allowed_artifact_types = parse_flag_value(&args[3..], "", "--types")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let key_out = parse_flag_value(&args[3..], "-o", "--out").unwrap_or_else(|| {
                eprintln!("Missing required --out <signer.key.json>");
                std::process::exit(2);
            });
            let pub_out = parse_flag_value(&args[3..], "", "--pub-out");
            let scope = nexus_io::security::ArtifactSignerScope {
                allowed_orgs,
                allowed_artifact_types,
            };
            let (_, pub_desc) = nexus_io::security::init_artifact_signer_identity(
                std::path::Path::new(&key_out),
                pub_out.as_deref().map(std::path::Path::new),
                &key_id,
                &org,
                scope,
            )?;
            println!(
                "Initialized artifact signer '{}' -> secret={} pub={}",
                pub_desc.key_id,
                key_out,
                pub_out.as_deref().unwrap_or("(none)")
            );
            return Ok(());
        }
        "cluster" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            if sub == "drain" {
                let api = parse_flag_value(&args[3..], "", "--api")
                    .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
                let node_id = parse_flag_value(&args[3..], "", "--node-id").unwrap_or_else(|| {
                    eprintln!("Missing required --node-id <node-id>");
                    std::process::exit(2);
                });
                let undrain = args[3..].iter().any(|a| a == "--undrain");
                let op = load_cli_operator_key(&args[3..])?;
                let body = serde_json::json!({
                    "node_id": node_id,
                    "draining": !undrain
                });
                let (status, json) = cli_api_json_signed(
                    "POST",
                    &api,
                    "/api/v1/cluster/drain",
                    Some(&body),
                    &op,
                    &args[3..],
                )?;
                println!("{}", serde_json::to_string_pretty(&json)?);
                if status != 200 {
                    std::process::exit(1);
                }
                return Ok(());
            }
            if sub == "members" {
                let api = parse_flag_value(&args[3..], "", "--api")
                    .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
                let op = load_cli_operator_key(&args[3..])?;
                let (status, json) = cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/cluster/members",
                    None,
                    &op,
                    &args[3..],
                )?;
                println!("{}", serde_json::to_string_pretty(&json)?);
                if status != 200 {
                    std::process::exit(1);
                }
                return Ok(());
            }
            if sub != "init" {
                eprintln!("Usage: nexus cluster <init|members|drain> [OPTIONS]");
                std::process::exit(2);
            }
            let out = parse_flag_value(&args[3..], "-o", "--out")
                .unwrap_or_else(|| "cluster.json".to_string());
            let group = parse_flag_value(&args[3..], "-g", "--group")
                .unwrap_or_else(|| "pool:nexus-default".to_string());
            let org = parse_flag_value(&args[3..], "", "--org")
                .unwrap_or_else(|| "org-nexus".to_string());
            let admin_key_path = parse_flag_value(&args[3..], "", "--admin-key").unwrap_or_else(|| {
                eprintln!("Missing required --admin-key <admin.key.json>");
                std::process::exit(2);
            });
            let admin: nexus_io::security::OperatorLocalIdentity =
                serde_json::from_slice(&std::fs::read(&admin_key_path)?)?;
            let node_pubs_raw = parse_flag_value(&args[3..], "", "--node-pubs").unwrap_or_else(|| {
                eprintln!("Missing required --node-pubs <a.pub.json,b.pub.json,...>");
                std::process::exit(2);
            });
            let mut node_pubs = Vec::new();
            for p in node_pubs_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let desc: nexus_io::security::NodePublicDescriptor =
                    serde_json::from_slice(&std::fs::read(p)?)?;
                node_pubs.push(desc);
            }
            let mut operator_pubs = Vec::new();
            if let Some(op_raw) = parse_flag_value(&args[3..], "", "--operator-pubs") {
                for p in op_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    let desc: nexus_io::security::OperatorPublicDescriptor =
                        serde_json::from_slice(&std::fs::read(p)?)?;
                    operator_pubs.push(desc);
                }
            }
            let mut signer_pubs = Vec::new();
            if let Some(sp_raw) = parse_flag_value(&args[3..], "", "--signer-pubs") {
                for p in sp_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    let desc: nexus_io::security::ArtifactSignerPublicDescriptor =
                        serde_json::from_slice(&std::fs::read(p)?)?;
                    signer_pubs.push(desc);
                }
            }
            let cfg = nexus_io::daemon::init_cluster_bootstrap_from_public(
                std::path::Path::new(&out),
                &group,
                &org,
                &admin,
                &node_pubs,
                &operator_pubs,
                &signer_pubs,
            )?;
            println!(
                "Initialized public-only signed cluster '{}' ({} nodes, {} operators, {} signers) -> {}",
                cfg.group_id,
                cfg.nodes.len(),
                cfg.operators.len(),
                cfg.artifact_signers.len(),
                out
            );
            return Ok(());
        }
        "node" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            match sub {
                "init" => {
                    let node_id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                        eprintln!("Missing required --id <node-id>");
                        std::process::exit(2);
                    });
                    let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir")
                        .unwrap_or_else(|| format!("./data-{}", node_id));
                    let org = parse_flag_value(&args[3..], "", "--org")
                        .unwrap_or_else(|| "org-nexus".to_string());
                    let mesh_addr = parse_flag_value(&args[3..], "", "--mesh-addr").unwrap_or_else(|| {
                        eprintln!("Missing required --mesh-addr <ip:port>");
                        std::process::exit(2);
                    });
                    let api_addr = parse_flag_value(&args[3..], "", "--api-addr").unwrap_or_else(|| {
                        eprintln!("Missing required --api-addr <ip:port>");
                        std::process::exit(2);
                    });
                    let pub_out = parse_flag_value(&args[3..], "", "--pub-out");
                    let (_, pub_desc) = nexus_io::security::init_node_identity(
                        std::path::Path::new(&data_dir),
                        &node_id,
                        &org,
                        &mesh_addr,
                        &api_addr,
                        pub_out.as_deref().map(std::path::Path::new),
                    )?;
                    println!(
                        "Initialized node '{}' -> secret={}/identity.json pub={}",
                        pub_desc.node_id,
                        data_dir,
                        pub_out.as_deref().unwrap_or("(none)")
                    );
                    return Ok(());
                }
                "start" => {
                    let node_id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                        eprintln!("Missing required --id <node-id>");
                        std::process::exit(2);
                    });
                    let cluster_file = parse_flag_value(&args[3..], "-c", "--cluster").unwrap_or_else(|| {
                        eprintln!("Missing required --cluster <cluster.json>");
                        std::process::exit(2);
                    });
                    let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir")
                        .unwrap_or_else(|| format!("./data-{}", node_id));
                    let region = parse_flag_value(&args[3..], "", "--region")
                        .unwrap_or_else(|| "local".to_string());
                    let cpu_cores: u32 = parse_flag_value(&args[3..], "", "--cpu")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(8);
                    let ram_mb: u64 = parse_flag_value(&args[3..], "", "--ram-mb")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(16_384);
                    let enable_wasm = args[3..].iter().any(|a| a == "--wasm");
                    let enable_container = args[3..].iter().any(|a| a == "--container");
                    let enable_vm = args[3..].iter().any(|a| a == "--vm");
                    let dev_allow_unsigned_artifacts = args[3..]
                        .iter()
                        .any(|a| a == "--dev-allow-unsigned-artifacts");
                    let dev_allow_insecure_http = args[3..]
                        .iter()
                        .any(|a| a == "--dev-allow-insecure-http");
                    let tls_cert_pem = parse_flag_value(&args[3..], "", "--tls-cert")
                        .map(|p| std::fs::read(&p))
                        .transpose()?;
                    let tls_key_pem = parse_flag_value(&args[3..], "", "--tls-key")
                        .map(|p| std::fs::read(&p))
                        .transpose()?;
                    let tls_ca_pem = parse_flag_value(&args[3..], "", "--tls-ca")
                        .map(|p| std::fs::read(&p))
                        .transpose()?;
                    let mut cfg = nexus_io::daemon::NodeDaemonConfig::minimal(
                        node_id,
                        std::path::PathBuf::from(cluster_file),
                        std::path::PathBuf::from(data_dir),
                    );
                    cfg.region = region;
                    cfg.cpu_cores = cpu_cores;
                    cfg.ram_mb = ram_mb;
                    cfg.enable_wasm = enable_wasm;
                    cfg.wasm_slots = 4;
                    cfg.enable_container = enable_container;
                    cfg.container_slots = 4;
                    cfg.enable_vm = enable_vm;
                    cfg.vm_slots = 2;
                    cfg.dev_allow_unsigned_artifacts = dev_allow_unsigned_artifacts;
                    cfg.dev_allow_insecure_http = dev_allow_insecure_http;
                    cfg.tls_cert_pem = tls_cert_pem;
                    cfg.tls_key_pem = tls_key_pem;
                    cfg.tls_ca_pem = tls_ca_pem;
                    if args[3..].iter().any(|a| a == "--green") {
                        cfg.is_green = Some(true);
                    }
                    if let Some(gpu_spec) = parse_flag_value(&args[3..], "", "--gpu") {
                        // Format: "NVIDIA-RTX-4090:24576" (model:vram_mb)
                        let (name, vram_mb) = match gpu_spec.rsplit_once(':') {
                            Some((n, mb)) => (n.to_string(), mb.parse::<u64>().unwrap_or(8192)),
                            None => (gpu_spec, 8192),
                        };
                        let vram_bytes = vram_mb.saturating_mul(1024 * 1024);
                        cfg.advertised_gpus = Some(vec![nexus_io::compute::telemetry::GpuInfo {
                            name,
                            vram_total: vram_bytes,
                            vram_free: vram_bytes,
                            vram_measured: false,
                            backend: Some("operator-override".to_string()),
                        }]);
                    }
                    cfg.inference_endpoint =
                        parse_flag_value(&args[3..], "", "--inference-endpoint");
                    cfg.pgwire_addr = parse_flag_value(&args[3..], "", "--pgwire-addr");
                    cfg.mysqlwire_addr = parse_flag_value(&args[3..], "", "--mysqlwire-addr");
                    cfg.wire_require_auth =
                        args[3..].iter().any(|a| a == "--wire-require-auth");
                    cfg.overlay_wg = args[3..].iter().any(|a| a == "--overlay-wg");
                    if let Some(p) = parse_flag_value(&args[3..], "", "--overlay-wg-port")
                        .and_then(|v| v.parse::<u16>().ok())
                    {
                        cfg.overlay_wg_port = p;
                    }
                    if let Some(ifn) = parse_flag_value(&args[3..], "", "--overlay-wg-if") {
                        cfg.overlay_wg_interface = ifn;
                    }
                    // Repeatable `--overlay-peer node_id=ip:port` for Stage 1 explicit known endpoints
                    let mut idx_a = 3;
                    while idx_a + 1 < args.len() {
                        if args[idx_a] == "--overlay-peer" {
                            if let Some((nid, ep)) = args[idx_a + 1].split_once('=') {
                                cfg.overlay_static_peers
                                    .insert(nid.trim().to_string(), ep.trim().to_string());
                            }
                            idx_a += 2;
                        } else {
                            idx_a += 1;
                        }
                    }
                    cfg.overlay_relay = args[3..].iter().any(|a| a == "--overlay-relay");
                    cfg.overlay_relay_peer =
                        parse_flag_value(&args[3..], "", "--overlay-relay-peer");
                    cfg.stun_server = parse_flag_value(&args[3..], "", "--stun-server");
                    cfg.stun_endpoint = parse_flag_value(&args[3..], "", "--stun-endpoint");
                    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                    rt.block_on(nexus_io::daemon::run_node_daemon(cfg))?;
                    return Ok(());
                }
                "join" => {
                    run_node_join_cli(&args[3..])?;
                    return Ok(());
                }
                "rotate-overlay-key" => {
                    let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir").unwrap_or_else(|| {
                        eprintln!("Usage: nexus node rotate-overlay-key --data-dir <dir> [--kem <x-wing-768|ml-kem-768|ml-kem-1024>] [--api <url> --operator-key <admin.key.json> --tls-ca <ca.pem>]");
                        std::process::exit(2);
                    });
                    if let Some(api) = parse_flag_value(&args[3..], "", "--api") {
                        let op = load_cli_operator_key(&args[3..])?;
                        let (status, json) = cli_api_json_signed(
                            "POST",
                            &api,
                            "/api/v1/mesh/overlay/rotate-identity",
                            Some(&serde_json::json!({})),
                            &op,
                            &args[3..],
                        )?;
                        println!("{}", serde_json::to_string_pretty(&json)?);
                        if status != 200 {
                            std::process::exit(1);
                        }
                        return Ok(());
                    }
                    // Offline local recovery: read identity.json and atomically rotate overlay_identity.json
                    let id_raw = std::fs::read_to_string(std::path::Path::new(&data_dir).join("identity.json"))?;
                    let local_id: nexus_io::security::NodeLocalIdentity = serde_json::from_str(&id_raw)?;
                    let kem_alg = parse_flag_value(&args[3..], "", "--kem")
                        .map(|s| nexus_io::security::KemAlgorithm::parse(&s))
                        .transpose()?
                        .unwrap_or(nexus_io::security::KemAlgorithm::XWing768);
                    let rotated = nexus_io::storage::wireguard::rotate_overlay_identity_atomic(
                        std::path::Path::new(&data_dir),
                        &local_id.node_id,
                        &local_id.org_id,
                        &local_id.ed25519_pubkey,
                        kem_alg,
                    )?;
                    println!(
                        "Rotated overlay identity for '{}' (gen={}, wg_pubkey={}, kem={}) -> {}/overlay_identity.json",
                        rotated.node_id,
                        rotated.rotation_generation,
                        rotated.wg_pubkey_b64,
                        rotated.pq_kem_alg.as_str(),
                        data_dir
                    );
                    return Ok(());
                }
                "capabilities" => {
                    let api = parse_flag_value(&args[3..], "", "--api")
                        .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
                    let op = load_cli_operator_key(&args[3..])?;
                    let (status, json) = cli_api_json_signed(
                        "GET",
                        &api,
                        "/api/v1/node/capabilities",
                        None,
                        &op,
                        &args[3..],
                    )?;
                    println!("{}", serde_json::to_string_pretty(&json)?);
                    if status != 200 {
                        std::process::exit(1);
                    }
                    return Ok(());
                }
                _ => {
                    eprintln!("Usage: nexus node <init|start|join|capabilities> [OPTIONS]");
                    std::process::exit(2);
                }
            }
        }
        "join" => {
            run_node_join_cli(&args[2..])?;
            return Ok(());
        }
        "status" => {
            let api = parse_flag_value(&args[2..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[2..])?;
            let (status, json) = cli_api_json_signed(
                "GET",
                &api,
                "/api/v1/mesh/status",
                None,
                &op,
                &args[2..],
            )?;
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "devices" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "list" | "ls" => {
                    let mut qs = Vec::new();
                    if let Some(cls) = parse_flag_value(&args[3..], "", "--class") {
                        qs.push(format!("class={}", cls));
                    }
                    if let Some(nid) = parse_flag_value(&args[3..], "", "--node-id") {
                        qs.push(format!("node_id={}", nid));
                    }
                    let path = if qs.is_empty() {
                        "/api/v1/devices".to_string()
                    } else {
                        format!("/api/v1/devices?{}", qs.join("&"))
                    };
                    cli_api_json_signed("GET", &api, &path, None, &op, &args[3..])?
                }
                "advertise" => {
                    let body = serde_json::json!({});
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/devices/advertise",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                "leases" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/devices/leases",
                    None,
                    &op,
                    &args[3..],
                )?,
                "lease" => {
                    let node_id = parse_flag_value(&args[3..], "", "--node-id").unwrap_or_else(|| {
                        eprintln!("Missing required --node-id <node-id>");
                        std::process::exit(2);
                    });
                    let device_id = parse_flag_value(&args[3..], "", "--device-id").unwrap_or_else(|| {
                        eprintln!("Missing required --device-id <device-id>");
                        std::process::exit(2);
                    });
                    let lessee_id = parse_flag_value(&args[3..], "", "--lessee")
                        .unwrap_or_else(|| op.key_id.clone());
                    let access_mode = parse_flag_value(&args[3..], "", "--mode")
                        .unwrap_or_else(|| "exclusive".to_string());
                    let ttl_ms: u64 = parse_flag_value(&args[3..], "", "--ttl-ms")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(60_000);
                    let clock_sync_enabled = args[3..].iter().any(|a| a == "--clock-sync");
                    let body = serde_json::json!({
                        "lease_id": parse_flag_value(&args[3..], "", "--lease-id"),
                        "node_id": node_id,
                        "device_id": device_id,
                        "lessee_id": lessee_id,
                        "access_mode": access_mode,
                        "ttl_ms": ttl_ms,
                        "clock_sync_enabled": clock_sync_enabled
                    });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/devices/leases",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                "release" => {
                    let lease_id = parse_flag_value(&args[3..], "", "--lease-id").unwrap_or_else(|| {
                        eprintln!("Missing required --lease-id <lease-id>");
                        std::process::exit(2);
                    });
                    let path = format!("/api/v1/devices/leases/{}", lease_id);
                    cli_api_json_signed("DELETE", &api, &path, None, &op, &args[3..])?
                }
                _ => {
                    eprintln!("Usage: nexus devices <list|advertise|leases|lease|release> --api <url> --operator-key <op.key.json> [OPTIONS]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "inspect" => {
            let api = parse_flag_value(&args[2..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[2..])?;
            let cell_id = parse_flag_value(&args[2..], "", "--cell-id").unwrap_or_else(|| {
                eprintln!("Missing required --cell-id <id>");
                std::process::exit(2);
            });
            let replica_id = parse_flag_value(&args[2..], "", "--replica-id")
                .unwrap_or_else(|| "r0".to_string());
            let path = format!("/api/v1/cells/{}/{}", cell_id, replica_id);
            let (status, json) = cli_api_json_signed("GET", &api, &path, None, &op, &args[2..])?;
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "restore" => {
            let archive = parse_flag_value(&args[2..], "-a", "--archive").unwrap_or_else(|| {
                eprintln!("Missing required --archive <backup.nxbkup>");
                std::process::exit(2);
            });
            let data_dir = parse_flag_value(&args[2..], "-d", "--data-dir").unwrap_or_else(|| {
                eprintln!("Missing required --data-dir <dir>");
                std::process::exit(2);
            });
            let (pubkey, sig_alg) = if let Some(pub_path) =
                parse_flag_value(&args[2..], "", "--operator-pub")
            {
                let desc: nexus_io::security::OperatorPublicDescriptor =
                    serde_json::from_slice(&std::fs::read(&pub_path)?)?;
                let explicit_alg = parse_flag_value(&args[2..], "", "--sig-alg")
                    .map(|s| nexus_io::security::crypto::SignatureAlgorithm::parse(&s))
                    .transpose()?;
                if let Some(exp) = explicit_alg {
                    if exp != desc.sig_alg {
                        return Err(format!(
                            "Signature algorithm mismatch: --sig-alg={} disagrees with operator public descriptor '{}'",
                            exp.as_str(),
                            desc.sig_alg.as_str()
                        )
                        .into());
                    }
                }
                (desc.ed25519_pubkey, desc.sig_alg)
            } else {
                let pk = parse_flag_value(&args[2..], "", "--pubkey").unwrap_or_else(|| {
                    eprintln!("Missing required --pubkey <base64> (or --operator-pub <op.pub.json>)");
                    std::process::exit(2);
                });
                let alg = parse_flag_value(&args[2..], "", "--sig-alg")
                    .map(|s| nexus_io::security::crypto::SignatureAlgorithm::parse(&s))
                    .transpose()?
                    .unwrap_or(nexus_io::security::crypto::SignatureAlgorithm::Ed25519);
                (pk, alg)
            };
            std::fs::create_dir_all(&data_dir)?;
            let db_path = PathBuf::from(&data_dir).join("nexus.db");
            let ndb = nexus_db::NexusDb::open_disk(&db_path)?;
            let manifest = nexus_io::ops::restore_signed_backup_data_dir(
                std::path::Path::new(&archive),
                &ndb,
                std::path::Path::new(&data_dir),
                sig_alg,
                &pubkey,
            )?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            return Ok(());
        }
        "mesh" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "status" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/mesh/status",
                    None,
                    &op,
                    &args[3..],
                )?,
                "overlay" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/mesh/overlay",
                    None,
                    &op,
                    &args[3..],
                )?,
                "rotate-psk" => {
                    let target = parse_flag_value(&args[3..], "", "--target");
                    let body = serde_json::json!({ "target_node_id": target });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/mesh/overlay/rotate-psk",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                "dns" => {
                    let name = parse_flag_value(&args[3..], "", "--name");
                    let path = match name {
                        Some(n) => format!("/api/v1/mesh/dns?name={}", n),
                        None => "/api/v1/mesh/dns".to_string(),
                    };
                    cli_api_json_signed("GET", &api, &path, None, &op, &args[3..])?
                }
                _ => {
                    eprintln!("Usage: nexus mesh <status|overlay|rotate-psk|dns> --api <url> --operator-key <op.key.json> [--tls-ca <ca.crt>]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "keys" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "list" => cli_api_json_signed("GET", &api, "/api/v1/keys", None, &op, &args[3..])?,
                "revoke" => {
                    let key_id = parse_flag_value(&args[3..], "", "--key-id").unwrap_or_else(|| {
                        eprintln!("Missing required --key-id <id>");
                        std::process::exit(2);
                    });
                    let reason = parse_flag_value(&args[3..], "", "--reason")
                        .unwrap_or_else(|| "operator-revoked".to_string());
                    let body = serde_json::json!({ "key_id": key_id, "reason": reason });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/keys/revoke",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                _ => {
                    eprintln!("Usage: nexus keys <list|revoke> --api <url> --operator-key <op.key.json> [--tls-ca <ca.pem>]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "deploy" => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let api = parse_flag_value(&args[2..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[2..])?;
            let cell_id = parse_flag_value(&args[2..], "", "--cell-id").unwrap_or_else(|| {
                eprintln!("Missing required --cell-id <id>");
                std::process::exit(2);
            });
            let replica_id = parse_flag_value(&args[2..], "", "--replica-id")
                .unwrap_or_else(|| "r0".to_string());
            let backend = parse_flag_value(&args[2..], "", "--backend").unwrap_or_else(|| {
                eprintln!("Missing required --backend <wasm|container|vm>");
                std::process::exit(2);
            });
            let artifact_path = parse_flag_value(&args[2..], "", "--artifact").unwrap_or_else(|| {
                eprintln!("Missing required --artifact <file>");
                std::process::exit(2);
            });
            let artifact_bytes = std::fs::read(&artifact_path)?;
            let entrypoint = parse_flag_value(&args[2..], "", "--entrypoint");
            let cell_args: Vec<String> = parse_flag_value(&args[2..], "", "--args")
                .map(|s| s.split(',').map(|p| p.to_string()).collect())
                .unwrap_or_default();
            let cpu_cores: u32 = parse_flag_value(&args[2..], "", "--cpu")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let ram_mb: u64 = parse_flag_value(&args[2..], "", "--ram-mb")
                .and_then(|v| v.parse().ok())
                .unwrap_or(128);
            let require_hard_isolated = args[2..].iter().any(|a| a == "--hard-isolated");
            let payload = serde_json::json!({
                "cell_id": cell_id,
                "replica_id": replica_id,
                "backend": backend,
                "artifact_b64": B64.encode(&artifact_bytes),
                "cpu_cores": cpu_cores,
                "ram_mb": ram_mb,
                "require_hard_isolated": require_hard_isolated,
                "entrypoint": entrypoint,
                "args": cell_args
            });
            let (status, json) = cli_api_json_signed(
                "POST",
                &api,
                "/api/v1/cells/deploy",
                Some(&payload),
                &op,
                &args[2..],
            )?;
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "cell" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let cell_id = parse_flag_value(&args[3..], "", "--cell-id").unwrap_or_else(|| {
                eprintln!("Missing required --cell-id <id>");
                std::process::exit(2);
            });
            let replica_id = parse_flag_value(&args[3..], "", "--replica-id")
                .unwrap_or_else(|| "r0".to_string());
            let path = match sub {
                "inspect" | "terminate" => format!("/api/v1/cells/{}/{}", cell_id, replica_id),
                "migrate" => format!("/api/v1/cells/{}/{}/migrate", cell_id, replica_id),
                _ => {
                    eprintln!("Usage: nexus cell <inspect|terminate|migrate> --api <url> --operator-key <op.key.json> --cell-id <id> [--replica-id r0] [--target <node-id>]");
                    std::process::exit(2);
                }
            };
            let (method, body) = match sub {
                "inspect" => ("GET", None),
                "terminate" => ("DELETE", None),
                "migrate" => (
                    "POST",
                    Some(serde_json::json!({
                        "target_node_id": parse_flag_value(&args[3..], "", "--target"),
                        "reason": parse_flag_value(&args[3..], "", "--reason")
                    })),
                ),
                _ => unreachable!(),
            };
            let (status, json) =
                cli_api_json_signed(method, &api, &path, body.as_ref(), &op, &args[3..])?;
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "storage" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            if sub == "status" {
                let (status, json) = cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/storage/status",
                    None,
                    &op,
                    &args[3..],
                )?;
                println!("{}", serde_json::to_string_pretty(&json)?);
                if status != 200 {
                    std::process::exit(1);
                }
                return Ok(());
            }
            let bucket = parse_flag_value(&args[3..], "", "--bucket").unwrap_or_else(|| {
                eprintln!("Missing required --bucket <name>");
                std::process::exit(2);
            });
            match sub {
                "put" => {
                    let key = parse_flag_value(&args[3..], "", "--key").unwrap_or_else(|| {
                        eprintln!("Missing required --key <key>");
                        std::process::exit(2);
                    });
                    let file = parse_flag_value(&args[3..], "", "--file").unwrap_or_else(|| {
                        eprintln!("Missing required --file <path>");
                        std::process::exit(2);
                    });
                    let bytes = std::fs::read(&file)?;
                    let path = format!("/api/v1/storage/{}/{}", bucket, key);
                    let (status, _, resp) = cli_api_bytes_signed(
                        "PUT",
                        &api,
                        &path,
                        Some("application/octet-stream"),
                        &bytes,
                        &[],
                        &op,
                        &args[3..],
                    )?;
                    println!("{}", String::from_utf8_lossy(&resp));
                    if status != 200 {
                        std::process::exit(1);
                    }
                }
                "get" => {
                    let key = parse_flag_value(&args[3..], "", "--key").unwrap_or_else(|| {
                        eprintln!("Missing required --key <key>");
                        std::process::exit(2);
                    });
                    let out = parse_flag_value(&args[3..], "-o", "--out");
                    let path = format!("/api/v1/storage/{}/{}", bucket, key);
                    let (status, _, resp) = cli_api_bytes_signed(
                        "GET",
                        &api,
                        &path,
                        None,
                        &[],
                        &[],
                        &op,
                        &args[3..],
                    )?;
                    if status != 200 {
                        eprintln!("{}", String::from_utf8_lossy(&resp));
                        std::process::exit(1);
                    }
                    if let Some(out_path) = out {
                        std::fs::write(&out_path, &resp)?;
                        println!("Wrote {} bytes to {}", resp.len(), out_path);
                    } else {
                        println!("{}", String::from_utf8_lossy(&resp));
                    }
                }
                "ls" | "list" => {
                    let path = format!("/api/v1/storage/{}", bucket);
                    let (status, json) =
                        cli_api_json_signed("GET", &api, &path, None, &op, &args[3..])?;
                    println!("{}", serde_json::to_string_pretty(&json)?);
                    if status != 200 {
                        std::process::exit(1);
                    }
                }
                _ => {
                    eprintln!("Usage: nexus storage <status|put|get|ls> --api <url> --operator-key <op.key.json> [--bucket <name>] [--key <k>] [--file <path>] [--tls-ca <ca.pem>]");
                    std::process::exit(2);
                }
            }
            return Ok(());
        }
        "db" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let ns = parse_flag_value(&args[3..], "", "--ns").unwrap_or_else(|| "nexus".into());
            let db = parse_flag_value(&args[3..], "", "--db").unwrap_or_else(|| "main".into());
            match sub {
                "query" | "sql" => {
                    let surql = parse_flag_value(&args[3..], "-q", "--query").unwrap_or_else(|| {
                        eprintln!("Missing required --query <surql>");
                        std::process::exit(2);
                    });
                    let body = serde_json::json!({ "ns": ns, "db": db, "surql": surql });
                    let (status, json) = cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/db/query",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?;
                    println!("{}", serde_json::to_string_pretty(&json)?);
                    if status != 200 {
                        std::process::exit(1);
                    }
                }
                "status" => {
                    let (status, json) = cli_api_json_signed(
                        "GET",
                        &api,
                        "/api/v1/db/status",
                        None,
                        &op,
                        &args[3..],
                    )?;
                    println!("{}", serde_json::to_string_pretty(&json)?);
                    if status != 200 {
                        std::process::exit(1);
                    }
                }
                _ => {
                    eprintln!("Usage: nexus db <query|status> --api <url> --operator-key <op.key.json> [--ns nexus] [--db main] [--query <surql>]");
                    std::process::exit(2);
                }
            }
            return Ok(());
        }
        "compute" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "pool" => cli_api_json_signed("GET", &api, "/api/v1/compute/pool", None, &op, &args[3..])?,
                "gpu-adapters" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/compute/gpu/adapters",
                    None,
                    &op,
                    &args[3..],
                )?,
                "gpu-run" => {
                    let wgsl_path = parse_flag_value(&args[3..], "", "--wgsl").unwrap_or_else(|| {
                        eprintln!("Missing required --wgsl <shader.wgsl>");
                        std::process::exit(2);
                    });
                    let wgsl = std::fs::read_to_string(&wgsl_path)?;
                    let entry = parse_flag_value(&args[3..], "", "--entry")
                        .unwrap_or_else(|| "main".to_string());
                    let input_hex = parse_flag_value(&args[3..], "", "--input-hex");
                    let output_len: usize = parse_flag_value(&args[3..], "", "--output-len")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(16);
                    let wg_raw = parse_flag_value(&args[3..], "", "--workgroups")
                        .unwrap_or_else(|| "1,1,1".to_string());
                    let parts: Vec<u32> = wg_raw
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u32>().ok())
                        .collect();
                    let workgroups = [
                        parts.first().copied().unwrap_or(1).max(1),
                        parts.get(1).copied().unwrap_or(1).max(1),
                        parts.get(2).copied().unwrap_or(1).max(1),
                    ];
                    let body = serde_json::json!({
                        "entry_point": entry,
                        "wgsl": wgsl,
                        "input_hex": input_hex,
                        "output_len": output_len,
                        "workgroups": workgroups,
                        "allow_fallback_adapter": true,
                    });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/compute/gpu/run",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                "infer" => {
                    let model = parse_flag_value(&args[3..], "", "--model")
                        .unwrap_or_else(|| "llama3".to_string());
                    let prompt = parse_flag_value(&args[3..], "", "--prompt").unwrap_or_else(|| {
                        eprintln!("Missing required --prompt <text>");
                        std::process::exit(2);
                    });
                    let hw = parse_flag_value(&args[3..], "", "--hardware");
                    let body = serde_json::json!({
                        "kind": "inference",
                        "model": model,
                        "prompt": prompt,
                        "hardware_preference": hw
                    });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/compute/jobs",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                _ => {
                    eprintln!("Usage: nexus compute <pool|infer|gpu-adapters|gpu-run> --api <url> --operator-key <op.key.json> [--tls-ca <ca.pem>]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "plugin" | "plugins" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "list" | "ls" => cli_api_json_signed("GET", &api, "/api/v1/plugins", None, &op, &args[3..])?,
                "install" => {
                    let id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                        eprintln!("Missing required --id <plugin_id>");
                        std::process::exit(2);
                    });
                    let version = parse_flag_value(&args[3..], "", "--version")
                        .unwrap_or_else(|| "1.0.0".to_string());
                    let wasm_path = parse_flag_value(&args[3..], "", "--wasm").unwrap_or_else(|| {
                        eprintln!("Missing required --wasm <plugin.wasm|wat>");
                        std::process::exit(2);
                    });
                    let entry = parse_flag_value(&args[3..], "", "--entry")
                        .unwrap_or_else(|| "handle".to_string());
                    let wasm_bytes = std::fs::read(&wasm_path)?;
                    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                    let caps: Vec<String> = parse_flag_value(&args[3..], "", "--caps")
                        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                        .unwrap_or_default();
                    let sig_val = if let Some(sp) = parse_flag_value(&args[3..], "", "--sig") {
                        let s_txt = std::fs::read_to_string(&sp)?;
                        Some(serde_json::from_str::<serde_json::Value>(&s_txt)?)
                    } else {
                        None
                    };
                    let body = serde_json::json!({
                        "manifest": {
                            "plugin_id": id,
                            "version": version,
                            "entrypoint": entry,
                            "allowed_capabilities": caps,
                        },
                        "wasm_b64": B64.encode(&wasm_bytes),
                        "signature": sig_val,
                    });
                    cli_api_json_signed("POST", &api, "/api/v1/plugins", Some(&body), &op, &args[3..])?
                }
                "invoke" => {
                    let id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                        eprintln!("Missing required --id <plugin_id>");
                        std::process::exit(2);
                    });
                    let body = serde_json::json!({
                        "input_utf8": parse_flag_value(&args[3..], "", "--input-utf8"),
                        "input_hex": parse_flag_value(&args[3..], "", "--input-hex"),
                        "required_capability": parse_flag_value(&args[3..], "", "--cap"),
                    });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        &format!("/api/v1/plugins/{}/invoke", id),
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                "remove" | "uninstall" => {
                    let id = parse_flag_value(&args[3..], "", "--id").unwrap_or_else(|| {
                        eprintln!("Missing required --id <plugin_id>");
                        std::process::exit(2);
                    });
                    cli_api_json_signed(
                        "DELETE",
                        &api,
                        &format!("/api/v1/plugins/{}", id),
                        None,
                        &op,
                        &args[3..],
                    )?
                }
                _ => {
                    eprintln!("Usage: nexus plugin <list|install|invoke|remove> --api <url> --operator-key <op.key.json> [--tls-ca <ca.pem>]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 && status != 201 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "economy" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("balances");
            let api = parse_flag_value(&args[3..], "", "--api")
                .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
            let op = load_cli_operator_key(&args[3..])?;
            let (status, json) = match sub {
                "summary" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/economy/summary",
                    None,
                    &op,
                    &args[3..],
                )?,
                "balances" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/economy/balances",
                    None,
                    &op,
                    &args[3..],
                )?,
                "ledger" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/economy/ledger",
                    None,
                    &op,
                    &args[3..],
                )?,
                "disputes" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/economy/disputes",
                    None,
                    &op,
                    &args[3..],
                )?,
                "attestations" => cli_api_json_signed(
                    "GET",
                    &api,
                    "/api/v1/economy/attestations",
                    None,
                    &op,
                    &args[3..],
                )?,
                "settle" => {
                    let epoch_id = parse_flag_value(&args[3..], "", "--epoch-id");
                    let body = serde_json::json!({ "epoch_id": epoch_id });
                    cli_api_json_signed(
                        "POST",
                        &api,
                        "/api/v1/economy/settle",
                        Some(&body),
                        &op,
                        &args[3..],
                    )?
                }
                _ => {
                    eprintln!("Usage: nexus economy <summary|balances|ledger|disputes|attestations|settle> --api <url> --operator-key <op.key.json> [--tls-ca <ca.pem>]");
                    std::process::exit(2);
                }
            };
            println!("{}", serde_json::to_string_pretty(&json)?);
            if status != 200 {
                std::process::exit(1);
            }
            return Ok(());
        }
        "backup" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            match sub {
                "export" => {
                    let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir").unwrap_or_else(|| {
                        eprintln!("Missing required --data-dir <dir>");
                        std::process::exit(2);
                    });
                    let out = parse_flag_value(&args[3..], "-o", "--out").unwrap_or_else(|| {
                        eprintln!("Missing required --out <backup.nxbkup>");
                        std::process::exit(2);
                    });
                    let op = load_cli_operator_key(&args[3..])?;
                    let sig_alg = match parse_flag_value(&args[3..], "", "--sig-alg") {
                        Some(s) => {
                            let explicit =
                                nexus_io::security::crypto::SignatureAlgorithm::parse(&s)?;
                            if explicit != op.sig_alg {
                                return Err(format!(
                                    "Signature algorithm mismatch: --sig-alg={} disagrees with operator key '{}' (sig_alg={})",
                                    explicit.as_str(),
                                    op.key_id,
                                    op.sig_alg.as_str()
                                )
                                .into());
                            }
                            explicit
                        }
                        None => op.sig_alg,
                    };
                    let db_path = PathBuf::from(&data_dir).join("nexus.db");
                    let ndb = nexus_db::NexusDb::open_disk(&db_path)?;
                    let manifest = nexus_io::ops::export_signed_backup_data_dir(
                        &ndb,
                        std::path::Path::new(&data_dir),
                        std::path::Path::new(&out),
                        &op.key_id,
                        sig_alg,
                        &op.ed25519_privkey,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&manifest)?);
                }
                "restore" => {
                    let archive = parse_flag_value(&args[3..], "-a", "--archive").unwrap_or_else(|| {
                        eprintln!("Missing required --archive <backup.nxbkup>");
                        std::process::exit(2);
                    });
                    let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir").unwrap_or_else(|| {
                        eprintln!("Missing required --data-dir <dir>");
                        std::process::exit(2);
                    });
                    let (pubkey, sig_alg) = if let Some(pub_path) =
                        parse_flag_value(&args[3..], "", "--operator-pub")
                    {
                        let desc: nexus_io::security::OperatorPublicDescriptor =
                            serde_json::from_slice(&std::fs::read(&pub_path)?)?;
                        let explicit_alg = parse_flag_value(&args[3..], "", "--sig-alg")
                            .map(|s| nexus_io::security::crypto::SignatureAlgorithm::parse(&s))
                            .transpose()?;
                        if let Some(exp) = explicit_alg {
                            if exp != desc.sig_alg {
                                return Err(format!(
                                    "Signature algorithm mismatch: --sig-alg={} disagrees with operator public descriptor '{}'",
                                    exp.as_str(),
                                    desc.sig_alg.as_str()
                                )
                                .into());
                            }
                        }
                        (desc.ed25519_pubkey, desc.sig_alg)
                    } else {
                        let pk = parse_flag_value(&args[3..], "", "--pubkey").unwrap_or_else(|| {
                            eprintln!("Missing required --pubkey <base64> (or --operator-pub <op.pub.json>)");
                            std::process::exit(2);
                        });
                        let alg = parse_flag_value(&args[3..], "", "--sig-alg")
                            .map(|s| nexus_io::security::crypto::SignatureAlgorithm::parse(&s))
                            .transpose()?
                            .unwrap_or(nexus_io::security::crypto::SignatureAlgorithm::Ed25519);
                        (pk, alg)
                    };
                    std::fs::create_dir_all(&data_dir)?;
                    let db_path = PathBuf::from(&data_dir).join("nexus.db");
                    let ndb = nexus_db::NexusDb::open_disk(&db_path)?;
                    let manifest = nexus_io::ops::restore_signed_backup_data_dir(
                        std::path::Path::new(&archive),
                        &ndb,
                        std::path::Path::new(&data_dir),
                        sig_alg,
                        &pubkey,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&manifest)?);
                }
                _ => {
                    eprintln!("Usage: nexus backup <export|restore> --data-dir <dir> [--out <file> --operator-key <op.key.json> | --archive <file> (--pubkey <b64> | --operator-pub <op.pub.json>)] [--sig-alg <alg>]");
                    std::process::exit(2);
                }
            }
            return Ok(());
        }
        "service" => {
            if args.get(2).map(|s| s.as_str()) != Some("install") {
                eprintln!("Usage: nexus service install --platform <systemd|launchd|windows> --node-id <id> --cluster <cluster.json> --data-dir <dir> --tls-cert <cert.pem> --tls-key <key.pem> [--binary <path>] [--out <file>]");
                std::process::exit(2);
            }
            let platform = parse_flag_value(&args[3..], "-p", "--platform").unwrap_or_else(|| {
                if cfg!(target_os = "macos") {
                    "launchd".to_string()
                } else if cfg!(target_os = "windows") {
                    "windows".to_string()
                } else {
                    "systemd".to_string()
                }
            });
            let node_id = parse_flag_value(&args[3..], "", "--node-id")
                .unwrap_or_else(|| "node-a".to_string());
            let cluster_file = parse_flag_value(&args[3..], "", "--cluster")
                .unwrap_or_else(|| "/etc/nexus-io/cluster.json".to_string());
            let data_dir = parse_flag_value(&args[3..], "-d", "--data-dir")
                .unwrap_or_else(|| format!("/var/lib/nexus-io/{}", node_id));
            let tls_cert = parse_flag_value(&args[3..], "", "--tls-cert")
                .unwrap_or_else(|| "/etc/nexus-io/tls.crt".to_string());
            let tls_key = parse_flag_value(&args[3..], "", "--tls-key")
                .unwrap_or_else(|| "/etc/nexus-io/tls.key".to_string());
            let binary_path = parse_flag_value(&args[3..], "", "--binary")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/nexus"))
                });
            let artifact = nexus_io::ops::generate_service_unit(
                &platform,
                &binary_path,
                &node_id,
                std::path::Path::new(&cluster_file),
                std::path::Path::new(&data_dir),
                std::path::Path::new(&tls_cert),
                std::path::Path::new(&tls_key),
            )?;
            if let Some(out) = parse_flag_value(&args[3..], "-o", "--out") {
                if let Some(parent) = std::path::Path::new(&out).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&out, &artifact.content)?;
                println!(
                    "Wrote {} service unit to {} (suggested system path: {})",
                    artifact.platform,
                    out,
                    artifact.suggested_path.display()
                );
            } else {
                println!("{}", artifact.content);
            }
            return Ok(());
        }
        "completions" => {
            let shell = args.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let cmds = "node operator signer cluster status mesh join db devices storage compute keys deploy inspect cell backup restore service completions economy mcp lsp start serve check init install version help";
            match shell.as_str() {
                "bash" => {
                    println!(
                        "_nexus_completions() {{\n    local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    if [[ $COMP_CWORD -eq 1 ]]; then\n        COMPREPLY=( $(compgen -W \"{cmds}\" -- \"$cur\") )\n    fi\n}}\ncomplete -F _nexus_completions nexus"
                    );
                }
                "zsh" => {
                    println!(
                        "#compdef nexus\n_nexus() {{\n  local -a commands\n  commands=({cmds})\n  _describe 'command' commands\n}}\ncompdef _nexus nexus"
                    );
                }
                "fish" => {
                    for c in cmds.split_whitespace() {
                        println!("complete -c nexus -n '__fish_use_subcommand' -a '{c}'");
                    }
                }
                "powershell" | "pwsh" => {
                    let quoted: Vec<String> = cmds
                        .split_whitespace()
                        .map(|c| format!("'{}'", c))
                        .collect();
                    println!(
                        "Register-ArgumentCompleter -Native -CommandName nexus -ScriptBlock {{\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @({list}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n    }}\n}}",
                        list = quoted.join(", ")
                    );
                }
                _ => {
                    eprintln!("Usage: nexus completions <bash|zsh|fish|powershell>");
                    std::process::exit(2);
                }
            }
            return Ok(());
        }
        "mcp" => {
            #[cfg(feature = "ops-mcp")]
            {
                let sub = args.get(2).map(|s| s.as_str()).unwrap_or("serve");
                match sub {
                    "init-config" => {
                        let editor = parse_flag_value(&args[3..], "-e", "--editor")
                            .unwrap_or_else(|| "vscode".to_string());
                        let api = parse_flag_value(&args[3..], "", "--api")
                            .or_else(|| std::env::var("NEXUS_API_URL").ok())
                            .unwrap_or_else(|| "https://127.0.0.1:8443".to_string());
                        let out_dir = parse_flag_value(&args[3..], "-o", "--out-dir")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
                        let allow_mutations = args[3..].iter().any(|a| a == "--allow-mutations");
                        let bin = parse_flag_value(&args[3..], "", "--binary")
                            .unwrap_or_else(|| "nexus".to_string());
                        let written = nexus_mcp::write_editor_mcp_config(
                            &editor,
                            &bin,
                            &api,
                            allow_mutations,
                            &out_dir,
                        )?;
                        println!("Wrote {} MCP config to {}", editor, written.display());
                        return Ok(());
                    }
                    "serve" => {
                        let allow_mutations = args[3..].iter().any(|a| a == "--allow-mutations");
                        let http_bind = parse_flag_value(&args[3..], "", "--http");
                        let api_url = parse_flag_value(&args[3..], "", "--api")
                            .or_else(|| std::env::var("NEXUS_API_URL").ok())
                            .unwrap_or_else(|| "http://127.0.0.1:8101".to_string());
                        let op_opt = load_cli_operator_key(&args[3..]).ok();
                        let tls_opt = load_cli_tls_config(&args[3..]).ok().flatten();

                        struct SignedCliMcpBackend {
                            api: String,
                            op: Option<nexus_io::security::OperatorLocalIdentity>,
                            tls: Option<nexus_io::daemon::client::DaemonTlsClientConfig>,
                        }
                        impl nexus_mcp::McpDaemonBackend for SignedCliMcpBackend {
                            fn api_request<'a>(
                                &'a self,
                                method: &'a str,
                                path_and_query: &'a str,
                                body: Option<serde_json::Value>,
                            ) -> std::pin::Pin<
                                Box<
                                    dyn std::future::Future<
                                            Output = anyhow::Result<(u16, serde_json::Value)>,
                                        > + Send
                                        + 'a,
                                >,
                            > {
                                Box::pin(async move {
                                    let Some(ref op) = self.op else {
                                        anyhow::bail!("Missing --operator-key (or NEXUS_OPERATOR_KEY) for live signed daemon call {} {}", method, path_and_query);
                                    };
                                    let (st, val) = nexus_io::daemon::client::daemon_api_json_signed_with_alg_tls(
                                        method,
                                        &self.api,
                                        path_and_query,
                                        body.as_ref(),
                                        op.sig_alg,
                                        &op.key_id,
                                        &op.ed25519_privkey,
                                        self.tls.as_ref(),
                                    )
                                    .await?;
                                    Ok((st, val))
                                })
                            }
                        }

                        let mut cfg = nexus_mcp::McpServerConfig::default();
                        cfg.allow_mutations = allow_mutations;
                        cfg.bearer_token = parse_flag_value(&args[3..], "", "--auth-token")
                            .or_else(|| std::env::var("NEXUS_MCP_TOKEN").ok())
                            .filter(|t| !t.trim().is_empty());
                        if let Some(extra_origin) = parse_flag_value(&args[3..], "", "--allow-origin") {
                            cfg.allowed_origins.push(extra_origin);
                        }
                        let backend = std::sync::Arc::new(SignedCliMcpBackend {
                            api: api_url,
                            op: op_opt,
                            tls: tls_opt,
                        });
                        let server = std::sync::Arc::new(nexus_mcp::NexusMcpServer::new(cfg, backend));
                        let rt = tokio::runtime::Runtime::new()?;
                        if let Some(bind_str) = http_bind {
                            let addr: std::net::SocketAddr = bind_str.parse()?;
                            rt.block_on(server.serve_http(addr))?;
                        } else {
                            rt.block_on(server.serve_stdio())?;
                        }
                        return Ok(());
                    }
                    _ => {
                        eprintln!("Usage: nexus mcp <serve [--stdio | --http 127.0.0.1:8787] [--allow-mutations] | init-config --editor <antigravity|vscode|cursor|claude|zed>>");
                        std::process::exit(2);
                    }
                }
            }
            #[cfg(not(feature = "ops-mcp"))]
            {
                eprintln!("This binary was compiled without the 'ops-mcp' feature.");
                std::process::exit(2);
            }
        }
        "lsp" => {
            #[cfg(feature = "ops-lsp")]
            {
                let mut srv = nexus_lsp::NexusLspServer::new();
                srv.run_stdio()?;
                return Ok(());
            }
            #[cfg(not(feature = "ops-lsp"))]
            {
                eprintln!("This binary was compiled without the 'ops-lsp' feature.");
                std::process::exit(2);
            }
        }
        other => {
            eprintln!("❌ Unknown command '{}'", other);
            println!();
            print_cli_help();
            std::process::exit(2);
        }
    }
}

#[cfg(feature = "ops-shell")]
use nexus_io::{compute, db, economy, iam, js, shell, storage, ux};

#[cfg(feature = "ops-shell")]
use std::sync::Arc;
#[cfg(feature = "ops-shell")]
use std::time::Instant;
#[cfg(feature = "ops-shell")]
use nu_protocol::engine::{StateWorkingSet, Stack};
#[cfg(feature = "ops-shell")]
use nu_cmd_lang::create_default_context;
#[cfg(feature = "ops-shell")]
use nu_command::add_shell_command_context;
#[cfg(feature = "ops-shell")]
use nu_protocol::{Value, Span};

#[cfg(feature = "ops-shell")]
fn run_ops_shell_main(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let is_test = args.contains(&"--test".to_string());
    let launch_gui = args.contains(&"--gui".to_string())
        || std::env::var("NEXUS_GUI").as_deref() == Ok("1");
    let positional_args: Vec<String> = args.iter().skip(1).filter(|a| !a.starts_with("--")).cloned().collect();

    // 0. Native Device GUI Mode (`--gui` or `NEXUS_GUI=1`):
    // Spawns the embedded Nexus-IO gateway on a background thread and opens the OS-native WebView
    // (`WebView2` / `WKWebView` / `WebKitGTK`) on the main OS thread.
    if launch_gui {
        let mut cfg = ux::native_gui::NativeWindowConfig::default();
        if let Ok(url) = std::env::var("NEXUS_GUI_URL") {
            cfg.url = url;
        }
        std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for GUI gateway");
            rt.block_on(async {
                let db = Arc::new(db::Database::init().await);
                let bridge = Arc::new(
                    storage::BlobBridge::new(db.clone())
                        .await
                        .expect("Failed to init storage bridge"),
                );
                let gw = ux::UxGateway::new(db, bridge, ux::GatewayConfig::default());
                let _ = gw.start().await;
            });
        });
        ux::native_gui::launch_native_window(cfg)?;
        return Ok(());
    }

    // 1. Hyper-Fast Fluid-First Short-Circuit (Sub-50ms Path)
    // If the task is JS and doesn't require the shared Data Plane, bypass Tokio/DB entirely
    // We also skip short-circuit if --harden is used, as that requires the full command logic
    if positional_args.len() >= 2 && positional_args[0] == "js" && !args.contains(&"--harden".to_string()) && !args.contains(&"-z".to_string()) {
        let mut code = positional_args[1..].join(" ");
        
        // Basic heuristic: if it doesn't mention 'db', 'sql' or 'require', it's likely a pure fluid task
        if !code.contains("db") && !code.contains("sql") && !code.contains("require") {
            // Check if code is a file and read it
            if (code.ends_with(".js") || code.ends_with(".ts")) && std::path::Path::new(&code).exists() {
                if let Ok(content) = std::fs::read_to_string(&code) {
                    code = content;
                }
            }

            // AUTO-AOT CHECK: If code is complex (contains 'function'), skip short-circuit 
            // and fall through to full runtime (JsCommand::run) which handles AOT compilation.
            if code.contains("function") {
                // Do not execute short-circuit.
            } else {

            // Render using a minimal logic context (no DB/IAM required)
            let mut engine_state = create_default_context();
            engine_state = add_shell_command_context(engine_state);
            let mut stack = Stack::new();
            let current_dir = std::env::current_dir().unwrap_or_else(|_| "/".into());
            let current_dir_nu = Value::string(current_dir.to_string_lossy(), Span::unknown());
            
            // Set PWD in both engine env and stack
            stack.add_env_var("PWD".to_string(), current_dir_nu.clone());
            engine_state.add_env_var("PWD".to_string(), current_dir_nu);

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let _guard = rt.enter();
            // Lazy load DB: Pass None initially. The JS runtime will fail if SQL is accessed.
            // This restores the "instant" JS runtime behavior.
            let result = match js::JsClient::oneshot_async_blocking(code, None, Span::unknown()) {
                Ok(v) => v,
                Err(e) => {
                    nu_protocol::report_shell_error(None, &engine_state, &e);
                    std::process::exit(1);
                }
            };
            
            #[cfg(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios"))))]
            if let Err(e) = nu_cli::evaluate_commands(
                &nu_protocol::Spanned { item: "table".to_string(), span: nu_protocol::Span::unknown() },
                &mut engine_state,
                &mut stack,
                nu_protocol::PipelineData::Value(result, None),
                vec![],
                nu_cli::EvaluateCommandsOpts::default(),
            ) {
                 nu_protocol::report_shell_error(None, &engine_state, &e);
                 std::process::exit(1);
            }
            #[cfg(not(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios")))))]
            {
                println!("{}", result.to_abbreviated_string(&nu_protocol::Config::default()));
            }
            return Ok(());
            } // End of else (implied by indentation, but explicit check needed)
        }
    }

    // 2. Full-Genesis Fallback (Tokio + SurrealDB + Identity)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
        
    rt.block_on(async_main(args, is_test))
}

#[cfg(feature = "ops-shell")]
async fn async_main(args: Vec<String>, is_test: bool) -> Result<(), Box<dyn std::error::Error>> {
    let _start_time = Instant::now();
    // 2. Parallel Genesis (Full Planes for Complex Tasks)
    let db = Arc::new(db::Database::init().await);
    let js = js::JsClient::new(db.clone());
    let (_bridge, mut engine_state) = tokio::join!(
        async { 
            // We need a temporary DB handle for bridge init before the joint DB is ready, 
            // but Database::init() is async. 
            // Actually, BlobBridge needs the DB. So we must sequence this or use the DB after init.
            // Let's defer bridge init to after DB init.
            // Returning None for now in the join, will init after.
            let res: Option<Arc<storage::BlobBridge>> = None;
            res
        },
        async {
            let engine_state = create_default_context();
            add_shell_command_context(engine_state)
        }
    );
    
    // Now initialize the persistent bridge with the ready DB
    let bridge = Arc::new(storage::BlobBridge::new(db.clone()).await.expect("Failed to init storage bridge"));

    let kernel = Arc::new(iam::kernel::SecurityKernel::new(db.clone()));
    let economy = Arc::new(economy::EconomicKernel::new(db.clone()));
    
    // Initialize Mesh Network lazily (only when `vpn` feature is compiled AND `NEXUS_ENABLE_MESH=1`)
    #[cfg(feature = "net-vpn")]
    if std::env::var("NEXUS_ENABLE_MESH").as_deref() == Ok("1") {
        let db_clone = db.clone();
        let bridge_clone = bridge.clone();
        tokio::spawn(async move {
            match storage::WireGuardManager::init_mesh(db_clone.clone()).await {
                Ok(Some(interface)) => {
                    println!("✅ Mesh Interface Active. Starting Reactor...");
                    let reactor = Arc::new(storage::MeshReactor::new(
                        db_clone,
                        interface,
                        bridge_clone,
                    ));
                    reactor.start().await;
                }
                Ok(None) => {}
                Err(e) => eprintln!("⚠️  Mesh Initialization Warning: {}", e),
            }
        });
    }

    // 3. Presentation Plane (UX Gateway)
    let gateway_config = ux::GatewayConfig {
        enable_https: false, // Port 443 (Requires domain/cert)
        enable_http: true,   // Port 8080 (Dev redirect)
        ..Default::default()
    };
    
    let gateway = ux::UxGateway::new(db.clone(), bridge.clone(), gateway_config);
    tokio::spawn(async move {
        if let Err(e) = gateway.start().await {
            eprintln!("âŒ UX Gateway Error: {}", e);
        }
    });

    let mut working_set = StateWorkingSet::new(&engine_state);
    
    // Guarded Commands with SecurityKernel
    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(js::command::JsCommand { engine: js.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(db::command::SqlCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    // Stub banner to fix REPL error
    #[derive(Clone)]
    struct BannerStub;
    impl nu_protocol::engine::Command for BannerStub {
        fn name(&self) -> &str { "banner" }
        fn description(&self) -> &str { "Nexus-IO Banner Stub" }
        fn signature(&self) -> nu_protocol::Signature { nu_protocol::Signature::build("banner") }
        fn run(&self, _: &nu_protocol::engine::EngineState, _: &mut nu_protocol::engine::Stack, _: &nu_protocol::engine::Call, _: nu_protocol::PipelineData) -> Result<nu_protocol::PipelineData, nu_protocol::ShellError> {
            Ok(nu_protocol::PipelineData::empty())
        }
    }
    working_set.add_decl(Box::new(BannerStub));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(shell::host::HostScanCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(shell::host::HostStorageCommand),
        kernel: kernel.clone(),
    }));
    
    // Storage commands (Garage + WireGuard)
    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageInitCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageStatusCommand {
            bridge: bridge.clone(),
            db: db.clone(),
        }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageBucketCreateCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageBucketListCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));

    // Object commands
    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StoragePutCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageGetCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageListCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StorageDeleteCommand { bridge: bridge.clone() }),
        kernel: kernel.clone(),
    }));
    
    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StoragePeerAddCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(storage::StoragePeerListCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    // Compute commands (Nexus-IO)
    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(compute::command::ComputeScanCommand),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(compute::route_command::ComputeRouteCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(compute::grid_command::ComputeGridCommand { db: db.clone() }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(compute::run_command::ComputeRunCommand { 
            db: db.clone(),
            economy: economy.clone(),
        }),
        kernel: kernel.clone(),
    }));

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(compute::md_runtime::CellDeployCommand {
            db: db.clone(),
            bridge: bridge.clone(),
        }),
        kernel: kernel.clone(),
    }));

    #[cfg(feature = "ops-k8s")]
    {
        working_set.add_decl(Box::new(iam::GuardedCommand {
            inner: Box::new(compute::k8s_bridge::K8sImportCommand {
                db: db.clone(),
                bridge: bridge.clone(),
            }),
            kernel: kernel.clone(),
        }));

        working_set.add_decl(Box::new(iam::GuardedCommand {
            inner: Box::new(compute::k8s_bridge::K8sExportCommand),
            kernel: kernel.clone(),
        }));
    }

    working_set.add_decl(Box::new(iam::GuardedCommand {
        inner: Box::new(shell::verify_command::VerifyCommand { 
            db: db.clone(),
            bridge: bridge.clone(),
            economy: economy.clone(),
        }),
        kernel: kernel.clone(),
    }));




    
    let delta = working_set.render();
    let _ = engine_state.merge_delta(delta);
    let mut stack = Stack::new();
    let current_dir = std::env::current_dir()?;
    let current_dir_nu = Value::string(current_dir.to_string_lossy(), Span::unknown());
    
    // Set PWD in both engine env and stack
    stack.add_env_var("PWD".to_string(), current_dir_nu.clone());
    engine_state.add_env_var("PWD".to_string(), current_dir_nu);
    
    // Customize REPL Prompt
    stack.add_env_var(
        "PROMPT_INDICATOR".to_string(),
        Value::string("nexus> ".to_string(), Span::unknown())
    );
    stack.add_env_var(
        "PROMPT_INDICATOR_VI_INSERT".to_string(),
        Value::string(": ".to_string(), Span::unknown())
    );
    stack.add_env_var(
        "PROMPT_COMMAND".to_string(),
        Value::string("".to_string(), Span::unknown()) 
    );
    stack.add_env_var(
        "PROMPT_COMMAND_RIGHT".to_string(),
        Value::string("".to_string(), Span::unknown())
    );

    if is_test {
        println!(">> [Test] Verifying System-Native IAM Projection...");
        let mut response = db.client.query("SELECT VALUE username FROM user").await?;
        let users: Vec<String> = response.take(0)?;
        println!(">> [Test] Found {} system users projected into SurrealDB.", users.len());
        for user in users.iter().take(5) {
            println!("   - {}", user);
        }
        if users.len() > 5 { println!("   ... and {} more.", users.len() - 5); }
        
        if !users.is_empty() {
            println!(">> [Test] SUCCESS: System-Native Identity Verified.");
        } else {
            println!(">> [Test] FAIL: No users projected.");
        }
    }
    
    // We don't filter flags here because we want to pass flags like --harden to the commands
    let positional_args: Vec<String> = args.iter().skip(1).filter(|a| *a != "--test").cloned().collect();

    if !positional_args.is_empty() {
        let command = if (positional_args[0] == "sql" || positional_args[0] == "js") && positional_args.len() > 1 {
            // Separate optional flags (starting with -) from the query/code string
            let mut flags = Vec::new();
            let mut query_parts = Vec::new();
            
            for arg in &positional_args[1..] {
                if arg.starts_with("-") {
                    flags.push(arg.clone());
                } else {
                    query_parts.push(arg.clone());
                }
            }
            
            let query = query_parts.join(" ");
            let escaped = query.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$");
            
            let flags_str = if flags.is_empty() { String::new() } else { format!(" {}", flags.join(" ")) };
            format!("{}{} \"{}\"", positional_args[0], flags_str, escaped) 
        } else {
            positional_args.join(" ")
        };

        #[cfg(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios"))))]
        {
            let command_spanned = nu_protocol::Spanned {
                item: command,
                span: nu_protocol::Span::unknown(),
            };
            let result = nu_cli::evaluate_commands(
                &command_spanned,
                &mut engine_state,
                &mut stack,
                nu_protocol::PipelineData::empty(),
                vec![],
                nu_cli::EvaluateCommandsOpts::default(),
            );

            if let Err(e) = result {
                nu_protocol::report_shell_error(None, &engine_state, &e);
                std::process::exit(1);
            }
        }
        #[cfg(not(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios")))))]
        {
            let mut working_set = StateWorkingSet::new(&engine_state);
            let block = nu_parser::parse(&mut working_set, None, command.as_bytes(), false);
            if let Some(err) = working_set.parse_errors.first() {
                eprintln!("Parse error: {:?}", err);
                std::process::exit(1);
            }
            let _ = engine_state.merge_delta(working_set.render());
            match nu_engine::eval_block::<nu_protocol::debugger::WithoutDebug>(
                &engine_state,
                &mut stack,
                &block,
                nu_protocol::PipelineData::empty(),
            ) {
                Ok(out) => {
                    if let Ok(val) = out.body.into_value(nu_protocol::Span::unknown()) {
                        if !matches!(val, Value::Nothing { .. }) {
                            println!("{}", val.to_abbreviated_string(&nu_protocol::Config::default()));
                        }
                    }
                }
                Err(e) => {
                    nu_protocol::report_shell_error(None, &engine_state, &e);
                    std::process::exit(1);
                }
            }
        }
    } else {
        #[cfg(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios"))))]
        {
            let result = nu_cli::evaluate_repl(
                &mut engine_state,
                stack,
                None, 
                None, 
            );

            if let Err(e) = result {
                eprintln!("REPL Error: {:?}", e);
                std::process::exit(1);
            }
        }
        #[cfg(not(all(feature = "ops-shell", not(any(target_os = "android", target_os = "ios")))))]
        {
            println!(
                "🚀 Nexus-IO ({}) ready (headless profile — pass a command or rebuild with `--features shell` for interactive REPL).",
                nexus_io::runtime::CapabilityRegistry::active_profile()
            );
        }
    }

    Ok(())
}
