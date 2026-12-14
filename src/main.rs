//! stallo: the command-line client for stallod.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::Value;

use stallo::api::{self, Envelope, ExecResult, ImageInfo, NewResult, Request, Via, VmInfo};
use stallo::config::NetProfile;
use stallo::host::HostInfo;
use stallo::images::{Kind, Os};
use stallo::snapshot::{Restored, Snapshot, Taken};

#[derive(Parser)]
#[command(version, about = "Agent-first VMs on Ubuntu", propagate_version = true)]
struct Cli {
    /// Print machine-readable JSON.
    #[arg(long, global = true)]
    json: bool,
    /// API socket (default: $STALLO_SOCKET, else the production socket
    /// /run/stallo/api.sock if it is there, else the dev-mode socket; with
    /// both daemons running, one must be chosen).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a VM, start it and wait until it is ready (a VM from an
    /// installer ISO: until QEMU runs; install it over VNC).
    New {
        #[arg(default_value = "dev")]
        name: String,
        #[arg(long, default_value = "ubuntu-26.04")]
        image: String,
        /// [default: 2]
        #[arg(long)]
        cpus: Option<u32>,
        /// Memory, e.g. 2G or 1536M [default: 2G; 4G for an installer ISO
        /// or Windows].
        #[arg(long, value_parser = parse_mib)]
        mem: Option<u64>,
        /// Disk size, e.g. 20G [default: 20G; 32G for an installer ISO;
        /// 64G for Windows].
        #[arg(long, value_parser = parse_gib)]
        disk: Option<u64>,
        #[arg(long, value_enum, default_value = "offline")]
        net: Net,
        /// Forward a host TCP port into the guest (`--net internet` only),
        /// e.g. 8080:80. Host ports must be above 1024. Repeatable.
        #[arg(long = "forward", value_name = "HOST:GUEST")]
        forwards: Vec<String>,
        /// Host address the forwarded ports listen on.
        #[arg(long, default_value = "127.0.0.1", requires = "forwards")]
        bind: std::net::IpAddr,
        /// Return once QEMU runs, without waiting for the guest agent.
        #[arg(long)]
        no_wait: bool,
        /// Start with a VNC server (as `stallo set <vm> --vnc on`).
        #[arg(long)]
        vnc: bool,
    },
    /// List VMs.
    Ls,
    /// Start a stopped VM and wait until it is ready. A VM made from an
    /// installer ISO is not waited for, even with a guest agent installed.
    Start {
        vm: String,
        #[arg(long)]
        no_wait: bool,
    },
    /// Power a VM off (ACPI, then forced after 60 s).
    Stop {
        vm: String,
        /// Kill at once.
        #[arg(long)]
        force: bool,
    },
    /// Show the guest's windows and controls as text, from the Stallo UI
    /// helper in the guest (needs `stallo set <vm> --ui on`).
    Ui {
        vm: String,
        /// Only what contains this text.
        #[arg(long, conflicts_with = "all")]
        find: Option<String>,
        /// Every window and all text.
        #[arg(long)]
        all: bool,
        /// Longest output in characters (500-20000).
        #[arg(long)]
        max_chars: Option<u32>,
        /// Install the helper instead, through the guest agent (Linux:
        /// python3-gi and AT-SPI; Windows: virtio-win's guest tools); it
        /// starts at the next login (Windows: after a restart).
        #[arg(long, conflicts_with_all = ["find", "all", "max_chars"])]
        install: bool,
    },
    /// Run a command in the guest; its exit code is passed through.
    Exec {
        vm: String,
        /// Run as root instead of the guest user.
        #[arg(long)]
        admin: bool,
        /// Seconds before the command is killed (default 120, max 3600).
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    /// Run a command in a throwaway clone of a stopped VM; the clone is
    /// deleted afterwards (also on Ctrl-C). The exit code is passed through.
    Run {
        vm: String,
        /// Run as root instead of the guest user.
        #[arg(long)]
        admin: bool,
        /// Seconds before the command is killed (default 120, max 3600).
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    /// Copy a file between the host and a VM, e.g. `stallo cp notes.txt
    /// dev:/home/agent/notes.txt` or `stallo cp dev:/etc/os-release .`.
    Cp {
        src: String,
        dst: String,
        /// Read or write the guest file as root instead of the guest user.
        #[arg(long)]
        admin: bool,
    },
    /// Take a snapshot (with RAM and running programs if the VM runs; disk
    /// only if it is stopped), or delete one.
    Snap {
        vm: String,
        /// Snapshot name (default snap<N>).
        name: Option<String>,
        /// Delete snapshot NAME instead.
        #[arg(long, value_name = "NAME", conflicts_with = "name")]
        delete: Option<String>,
        /// Do not ask before deleting.
        #[arg(long, requires = "delete")]
        yes: bool,
    },
    /// List a VM's snapshots.
    Snaps { vm: String },
    /// Go back to a snapshot (default: the newest). A RAM snapshot brings
    /// the running guest back; a disk-only one needs the VM stopped.
    Restore { vm: String, name: Option<String> },
    /// Let agents (MCP) control a VM, or stop them.
    Agent {
        vm: String,
        #[arg(value_enum)]
        state: OnOff,
    },
    /// Change VM settings; they apply from the VM's next start.
    #[command(group(clap::ArgGroup::new("change").required(true).multiple(true)))]
    Set {
        vm: String,
        /// A VNC server on a Unix socket for humans (never TCP); reach it
        /// with `ssh -L 5901:<socket> <host>`.
        #[arg(long, value_enum, group = "change")]
        vnc: Option<OnOff>,
        /// vCPUs (the VM must be stopped).
        #[arg(long, group = "change")]
        cpus: Option<u32>,
        /// Memory, e.g. 4G or 1536M (the VM must be stopped).
        #[arg(long, value_parser = parse_mib, group = "change")]
        mem: Option<u64>,
        /// Network profile of a VM made from an installer ISO (the VM must
        /// be stopped).
        #[arg(long, value_enum, group = "change")]
        net: Option<Net>,
        /// The channel for the Stallo UI helper in the guest (the VM must
        /// be stopped and have no RAM snapshots).
        #[arg(long, value_enum, group = "change")]
        ui: Option<OnOff>,
        /// Empty the CD-ROM drive of a VM made from an installer ISO
        /// (`eject`), or put a pulled ISO in it (its image id).
        #[arg(long, value_name = "eject|ISO", group = "change")]
        cdrom: Option<String>,
        /// The guest account that exec and cp run as without --admin
        /// (default: agent; `agent` restores it); applies to the next call.
        #[arg(long, value_name = "USER", group = "change")]
        guest_user: Option<String>,
        /// No password for sudo, admin dialogs or login for the guest user
        /// in a running Linux guest (`off` asks for passwords again).
        #[arg(long, value_enum, group = "change")]
        passwordless: Option<OnOff>,
        /// Guest monitors, 1 to 3 (the VM must be stopped; VMs from an
        /// installer ISO). They sit left to right, screen 1 first.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=i64::from(stallo::config::MAX_SCREENS)), group = "change")]
        screens: Option<u8>,
    },
    /// Continue a paused VM (for example after the disk watchdog paused it).
    Resume { vm: String },
    /// Show host resources and what VMs use.
    Host,
    /// Delete a stopped VM and all its files.
    Rm {
        vm: String,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
    /// Serve the agent tools over MCP on stdin/stdout, or register them
    /// with Claude Code (`stallo mcp install`).
    #[command(args_conflicts_with_subcommands = true)]
    Mcp {
        #[command(subcommand)]
        action: Option<McpCmd>,
        /// Serve over streamable HTTP on IP:PORT instead of stdio. Only
        /// loopback or a Tailscale address; needs --token-file.
        #[arg(long, value_name = "IP:PORT", value_parser = stallo::mcp_http::parse_addr, requires = "token_file")]
        http: Option<std::net::SocketAddr>,
        /// File with the bearer token for --http (mode 0600, at least 32
        /// characters), e.g. from `head -c 32 /dev/urandom | base64`.
        #[arg(long, value_name = "FILE", requires = "http")]
        token_file: Option<PathBuf>,
    },
    /// List images, download, import or delete one.
    Images {
        #[command(subcommand)]
        action: Option<ImagesCmd>,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// Add `stallo mcp` to Claude Code's user config (`claude mcp add`), or
    /// print the JSON for other MCP clients if `claude` is not installed.
    Install,
}

#[derive(Subcommand)]
enum ImagesCmd {
    /// Download and verify an image.
    Pull { id: String },
    /// Import an installer ISO you downloaded yourself. It is copied into
    /// Stallo as is: nothing verifies it.
    Import {
        /// The ISO file (read with your own rights).
        path: PathBuf,
        /// What the ISO installs.
        #[arg(long, value_enum)]
        os: ImportOs,
        /// The image id (`local-` is added if missing; default: from the
        /// file name).
        #[arg(long)]
        id: Option<String>,
        /// A label for `stallo images`: letters, digits, spaces, `.`, `_`
        /// and `-` (default: the id).
        #[arg(long)]
        name: Option<String>,
    },
    /// Delete a cached image (refused while a VM uses it). To get a newer
    /// build of a moving image, delete it and pull it again.
    Rm {
        id: String,
        /// Do not ask.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ImportOs {
    Windows,
    Linux,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Net {
    Offline,
    Internet,
}

impl From<Net> for NetProfile {
    fn from(net: Net) -> Self {
        match net {
            Net::Offline => Self::Offline,
            Net::Internet => Self::Internet,
        }
    }
}

/// Exit code for errors of stallo itself (daemon unreachable, no such VM,
/// timeout...), so they differ from a guest command's own exit code.
const STALLO_ERROR: u8 = 125;

fn main() -> ExitCode {
    let cli = Cli::parse();
    // stdout is the MCP channel for `stallo mcp`: errors go to stderr.
    let json = cli.json && !matches!(cli.command, Cmd::Mcp { action: None, .. });
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e.into(), json),
    };
    match rt.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => fail(&e, json),
    }
}

fn fail(e: &anyhow::Error, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::json!({"ok": false, "error": format!("{e:#}")})
        );
    } else {
        eprintln!("stallo: {}", terminal_text(&format!("{e:#}")));
    }
    ExitCode::from(STALLO_ERROR)
}

/// `s` without control or bidi characters, line by line: errors can
/// carry text from a guest (QGA and QMP replies), which must not drive the
/// terminal.
fn terminal_text(s: &str) -> String {
    s.lines()
        .map(|l| stallo::printable(l, 4096))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let explicit_socket = cli
        .socket
        .or_else(|| std::env::var_os("STALLO_SOCKET").map(PathBuf::from));
    let socket = match explicit_socket.clone() {
        Some(s) => s,
        None => stallo::paths::default_socket()?,
    };
    let call = |request: Request| {
        let socket = socket.clone();
        async move {
            api::call(
                &socket,
                &Envelope {
                    via: Via::Cli,
                    request,
                },
            )
            .await
        }
    };
    let json = cli.json;
    let print_json = |v: &Value| println!("{}", serde_json::to_string_pretty(v).unwrap());

    let is_run = matches!(cli.command, Cmd::Run { .. });
    match cli.command {
        Cmd::New {
            name,
            image,
            cpus,
            mem,
            disk,
            net,
            forwards,
            bind,
            no_wait,
            vnc,
        } => {
            let net = net.into();
            let forwards = forwards
                .iter()
                .map(|f| stallo::net::parse_forward(f, bind))
                .collect::<Result<_>>()?;
            let (def_cpus, def_mem, def_disk) = match stallo::images::find(&image) {
                Ok(e) => new_defaults(Some(e.kind), Some(e.os)),
                // An image only the daemon knows: ask it what it is.
                Err(_) => {
                    let images: Vec<ImageInfo> =
                        serde_json::from_value(call(Request::Images).await?)?;
                    let info = images.into_iter().find(|i| i.id == image);
                    new_defaults(info.as_ref().and_then(|i| i.kind), info.and_then(|i| i.os))
                }
            };
            let v = call(Request::New {
                vcpus: cpus.unwrap_or(def_cpus),
                memory_mib: mem.unwrap_or(def_mem),
                disk_gib: disk.unwrap_or(def_disk),
                name,
                image,
                net,
                forwards,
                wait: !no_wait,
                vnc,
            })
            .await?;
            if json {
                print_json(&v);
            } else {
                let r: NewResult = serde_json::from_value(v)?;
                let when = match r.ready_ms {
                    Some(ms) => format!("ready in {:.0}s", ms as f64 / 1000.0),
                    None => "started".to_owned(),
                };
                println!("{}  {when}  {}", r.vm.name, summary(&r.vm));
            }
        }
        Cmd::Ls => {
            let v = call(Request::List).await?;
            if json {
                print_json(&v);
            } else {
                let vms: Vec<VmInfo> = serde_json::from_value(v)?;
                print_table(&vms);
            }
        }
        Cmd::Start { vm, no_wait } => {
            let v = call(Request::Start {
                name: vm.clone(),
                wait: !no_wait,
            })
            .await?;
            if json {
                print_json(&v);
            } else {
                println!("{vm}  started");
            }
        }
        Cmd::Stop { vm, force } => {
            call(Request::Stop {
                name: vm.clone(),
                force,
            })
            .await?;
            if !json {
                println!("{vm}  stopped");
            }
        }
        Cmd::Exec {
            vm,
            admin,
            timeout,
            argv,
        }
        | Cmd::Run {
            vm,
            admin,
            timeout,
            argv,
        } => {
            let request = if is_run {
                Request::Run {
                    name: vm,
                    argv,
                    admin,
                    timeout_s: timeout,
                }
            } else {
                Request::Exec {
                    name: vm,
                    argv,
                    admin,
                    timeout_s: timeout,
                    stdin: None,
                }
            };
            let v = call(request).await?;
            let r: ExecResult = serde_json::from_value(v.clone())?;
            if json {
                print_json(&v);
            } else {
                std::io::stdout().write_all(r.stdout.as_bytes())?;
                std::io::stderr().write_all(r.stderr.as_bytes())?;
                if r.truncated {
                    eprintln!("stallo: output truncated");
                }
            }
            return Ok(ExitCode::from(u8::try_from(r.exit_code).unwrap_or(255)));
        }
        Cmd::Cp { src, dst, admin } => {
            let bytes = match (guest_path(&src), guest_path(&dst)) {
                (None, Some((vm, path))) => upload(&call, &src, vm, path, admin).await?,
                (Some((vm, path)), None) => download(&call, vm, path, &dst, admin).await?,
                _ => bail!("copy between the host and a VM: one side must be <vm>:/path"),
            };
            if json {
                print_json(&serde_json::json!({"bytes": bytes}));
            } else {
                println!("copied {bytes} bytes");
            }
        }
        Cmd::Snap {
            vm,
            delete: Some(tag),
            yes,
            ..
        } => {
            if !yes {
                confirm(&format!("Delete snapshot {tag} of {vm}?"))?;
            }
            call(Request::SnapshotDelete {
                name: vm.clone(),
                tag: tag.clone(),
            })
            .await?;
            if !json {
                println!("{vm}  snapshot {tag} deleted");
            }
        }
        Cmd::Snap { vm, name, .. } => {
            let v = call(Request::Snapshot {
                name: vm.clone(),
                tag: name,
            })
            .await?;
            if json {
                print_json(&v);
            } else {
                let t: Taken = serde_json::from_value(v)?;
                println!("{vm}  {}", taken_line(&t));
            }
        }
        Cmd::Ui {
            vm,
            find,
            all,
            max_chars,
            install,
        } => {
            let v = call(if install {
                Request::UiInstall { name: vm }
            } else {
                Request::UiTree {
                    name: vm,
                    find,
                    all,
                    max_chars,
                }
            })
            .await?;
            if json {
                print_json(&v);
            } else {
                // Already cleaned by the daemon: no control characters.
                println!("{}", v["text"].as_str().unwrap_or_default());
            }
        }
        Cmd::Snaps { vm } => {
            let v = call(Request::Snapshots { name: vm }).await?;
            if json {
                print_json(&v);
            } else {
                let list: Vec<Snapshot> = serde_json::from_value(v)?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                print!("{}", snaps_table(&list, now));
            }
        }
        Cmd::Restore { vm, name } => {
            let v = call(Request::Restore {
                name: vm.clone(),
                tag: name,
            })
            .await?;
            if json {
                print_json(&v);
            } else {
                let r: Restored = serde_json::from_value(v)?;
                println!("{vm}  {}", restored_line(&r));
            }
        }
        Cmd::Set {
            vm,
            vnc,
            cpus,
            mem,
            net,
            ui,
            cdrom,
            guest_user,
            passwordless,
            screens,
        } => {
            // First, so a running VM is refused before VNC changes.
            let resources = if cpus.is_some() || mem.is_some() {
                let v = call(Request::SetResources {
                    name: vm.clone(),
                    vcpus: cpus,
                    memory_mib: mem,
                })
                .await?;
                if !json {
                    let info: VmInfo = serde_json::from_value(v.clone())?;
                    println!("{vm}  {}", summary(&info));
                }
                Some(v)
            } else {
                None
            };
            let mut net_result = None;
            if let Some(net) = net {
                let v = call(Request::SetNet {
                    name: vm.clone(),
                    net: net.into(),
                })
                .await
                .map_err(|e| match resources {
                    Some(_) => e.context(format!(
                        "the CPU/memory change of {vm} was applied, the network change was not"
                    )),
                    None => e,
                })?;
                if !json {
                    let info: VmInfo = serde_json::from_value(v.clone())?;
                    println!("{vm}  {}", summary(&info));
                }
                net_result = Some(v);
            }
            let mut ui_result = None;
            if let Some(ui) = ui {
                let on = matches!(ui, OnOff::On);
                let v = call(Request::SetUi {
                    name: vm.clone(),
                    on,
                })
                .await
                .map_err(|e| match (&resources, &net_result) {
                    (None, None) => e,
                    _ => e.context(format!(
                        "the other changes of {vm} were applied, the UI channel was not"
                    )),
                })?;
                if !json {
                    println!("{vm}  ui {}", if on { "on" } else { "off" });
                }
                ui_result = Some(v);
            }
            let mut vnc_result = None;
            if let Some(vnc) = vnc {
                let on = matches!(vnc, OnOff::On);
                let v = call(Request::SetVnc {
                    name: vm.clone(),
                    on,
                })
                .await
                .map_err(|e| match (&resources, &net_result, &ui_result) {
                    (None, None, None) => e,
                    _ => e.context(format!(
                        "the other changes of {vm} were applied, VNC was not"
                    )),
                })?;
                if !json {
                    let when = if v["running"] == true {
                        " from the next start"
                    } else {
                        ""
                    };
                    println!("{vm}  vnc {}{when}", if on { "on" } else { "off" });
                    if let Some(sock) = v["socket"].as_str() {
                        println!("socket: {sock}");
                    }
                }
                vnc_result = Some(v);
            }
            let mut cdrom_result = None;
            if let Some(cdrom) = cdrom {
                let iso = (cdrom != "eject").then_some(cdrom);
                let v = call(Request::SetCdrom {
                    name: vm.clone(),
                    iso: iso.clone(),
                })
                .await
                .map_err(|e| {
                    match (&resources, &net_result, &ui_result, &vnc_result) {
                        (None, None, None, None) => e,
                        _ => e.context(format!(
                            "the other changes of {vm} were applied, the CD-ROM change was not"
                        )),
                    }
                })?;
                if !json {
                    let when = if v["running"] == true {
                        " from the next start"
                    } else {
                        ""
                    };
                    match &iso {
                        Some(iso) => println!("{vm}  cdrom {iso}{when}"),
                        None => println!("{vm}  cdrom ejected{when}"),
                    }
                }
                cdrom_result = Some(v);
            }
            let mut user_result = None;
            if let Some(user) = guest_user {
                let v = call(Request::SetGuestUser {
                    name: vm.clone(),
                    user: Some(user.clone()),
                })
                .await
                .map_err(|e| {
                    match (
                        &resources,
                        &net_result,
                        &ui_result,
                        &vnc_result,
                        &cdrom_result,
                    ) {
                        (None, None, None, None, None) => e,
                        _ => e.context(format!(
                            "the other changes of {vm} were applied, the guest user was not"
                        )),
                    }
                })?;
                if !json {
                    println!("{vm}  guest user {user}");
                }
                user_result = Some(v);
            }
            let mut passwordless_result = None;
            if let Some(state) = passwordless {
                let v = call(Request::SetPasswordless {
                    name: vm.clone(),
                    on: matches!(state, OnOff::On),
                })
                .await
                .map_err(|e| {
                    match (
                        &resources,
                        &net_result,
                        &ui_result,
                        &vnc_result,
                        &cdrom_result,
                        &user_result,
                    ) {
                        (None, None, None, None, None, None) => e,
                        _ => e.context(format!(
                            "the other changes of {vm} were applied, passwordless was not"
                        )),
                    }
                })?;
                if !json {
                    println!("{}", v.as_str().unwrap_or_default());
                }
                passwordless_result = Some(v);
            }
            let mut screens_result = None;
            if let Some(screens) = screens {
                let earlier = [
                    resources.is_some(),
                    net_result.is_some(),
                    ui_result.is_some(),
                    vnc_result.is_some(),
                    cdrom_result.is_some(),
                    user_result.is_some(),
                    passwordless_result.is_some(),
                ]
                .contains(&true);
                let v = call(Request::SetScreens {
                    name: vm.clone(),
                    screens,
                })
                .await
                .map_err(|e| match earlier {
                    false => e,
                    true => e.context(format!(
                        "the other changes of {vm} were applied, the screens were not"
                    )),
                })?;
                if !json {
                    println!("{vm}  screens {screens}");
                    if let Some(note) = v["note"].as_str() {
                        println!("note: {note}");
                    }
                }
                screens_result = Some(v);
            }
            if json {
                print_json(&serde_json::json!({
                    "resources": resources,
                    "net": net_result,
                    "ui": ui_result,
                    "vnc": vnc_result,
                    "cdrom": cdrom_result,
                    "guest_user": user_result,
                    "passwordless": passwordless_result,
                    "screens": screens_result,
                }));
            }
        }
        Cmd::Agent { vm, state } => {
            let on = matches!(state, OnOff::On);
            call(Request::SetAgent {
                name: vm.clone(),
                on,
            })
            .await?;
            if !json {
                if on {
                    println!("{vm}  agent control on");
                } else {
                    println!("{vm}  agent control off (agent calls already running finish first)");
                }
            }
        }
        Cmd::Resume { vm } => {
            call(Request::Resume { name: vm.clone() }).await?;
            if !json {
                println!("{vm}  resumed");
            }
        }
        Cmd::Host => {
            let v = call(Request::Host).await?;
            if json {
                print_json(&v);
            } else {
                let h: HostInfo = serde_json::from_value(v)?;
                print!("{h}");
            }
        }
        Cmd::Rm { vm, yes } => {
            if !yes {
                confirm(&format!("Delete VM {vm} and all its files?"))?;
            }
            call(Request::Rm { name: vm.clone() }).await?;
            if !json {
                println!("{vm}  removed");
            }
        }
        Cmd::Mcp {
            action: None,
            http: Some(addr),
            token_file: Some(token),
        } => stallo::mcp_http::serve(socket, addr, &token).await?,
        Cmd::Mcp { action: None, .. } => stallo::mcp::serve_stdio(socket).await?,
        Cmd::Mcp {
            action: Some(McpCmd::Install),
            ..
        } => {
            let exe = std::env::current_exe()?;
            let path = std::env::var_os("PATH").unwrap_or_default();
            // Claude Code starts the server from a project directory.
            let socket = explicit_socket.map(std::path::absolute).transpose()?;
            print!("{}", mcp_install(&exe, socket.as_deref(), &path)?);
        }
        Cmd::Images { action } => {
            // Pull, import and rm: show the catalog afterwards.
            match action {
                Some(ImagesCmd::Pull { id }) => {
                    call(Request::Pull { image: id }).await?;
                }
                Some(ImagesCmd::Import { path, os, id, name }) => {
                    import(&socket, &path, os, id, name).await?;
                }
                Some(ImagesCmd::Rm { id, yes }) => {
                    if !yes {
                        confirm(&format!(
                            "Delete image {id}? A later VM needs it pulled again."
                        ))?;
                    }
                    call(Request::ImageRm { image: id }).await?;
                }
                None => {}
            }
            let v = call(Request::Images).await?;
            if json {
                print_json(&v);
            } else {
                let images: Vec<ImageInfo> = serde_json::from_value(v)?;
                print!("{}", images_table(&images));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The arguments `stallo mcp` needs: `[--socket <path>] mcp`.
fn mcp_args(socket: Option<&std::path::Path>) -> Vec<std::ffi::OsString> {
    let mut args = Vec::new();
    if let Some(s) = socket {
        args.extend(["--socket".into(), s.as_os_str().to_owned()]);
    }
    args.push("mcp".into());
    args
}

/// Registers `stallo mcp` with Claude Code for this user when `claude` is
/// on `path`; otherwise returns the JSON snippet for any MCP client.
fn mcp_install(
    exe: &std::path::Path,
    socket: Option<&std::path::Path>,
    path: &std::ffi::OsStr,
) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    // Only absolute PATH entries: an empty or relative one would run a
    // `claude` from the current directory.
    let claude = std::env::split_paths(path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("claude"))
        .find(|c| {
            std::fs::metadata(c).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        });
    let Some(claude) = claude else {
        let args: Vec<String> = mcp_args(socket)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let snippet = serde_json::json!({"mcpServers": {"stallo": {
            "command": exe, "args": args}}});
        return Ok(format!(
            "claude is not installed; add this to your MCP client's config:\n{}\n",
            serde_json::to_string_pretty(&snippet)?
        ));
    };
    let status = std::process::Command::new(&claude)
        .args(["mcp", "add", "--scope", "user", "stallo", "--"])
        .arg(exe)
        .args(mcp_args(socket))
        .status()
        .with_context(|| format!("cannot run {}", claude.display()))?;
    ensure!(status.success(), "claude mcp add failed ({status})");
    Ok("stallo is now an MCP server in Claude Code (user scope)\n".to_owned())
}

/// `vm:/abs/path` names a guest file; anything else is a host path.
fn guest_path(arg: &str) -> Option<(&str, &str)> {
    let (vm, path) = arg.split_once(':')?;
    (stallo::config::validate_name(vm).is_ok() && path.starts_with('/')).then_some((vm, path))
}

/// Largest file `stallo cp` copies from a guest, so a hostile guest
/// cannot fill the host disk with an endless file.
const MAX_DOWNLOAD: u64 = 16 << 30;

/// Copies a host file into the guest in appended chunks (requests are
/// capped at 1 MiB). Not atomic: the first chunk replaces the guest file,
/// so a failure midway leaves a partial file. A guest path ending in `/`
/// gets the host file's name.
async fn upload<F, Fut>(call: &F, src: &str, vm: &str, path: &str, admin: bool) -> Result<u64>
where
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    use base64::Engine;
    use std::io::Read;
    let mut path = path.to_owned();
    if path.ends_with('/') {
        let name = std::path::Path::new(src)
            .file_name()
            .and_then(|n| n.to_str())
            .context("the host path has no file name")?;
        path.push_str(name);
    }
    let mut file = std::fs::File::open(src).with_context(|| format!("cannot open {src}"))?;
    let mut chunk = Vec::with_capacity(api::FILE_WRITE_CHUNK);
    let mut total = 0u64;
    loop {
        chunk.clear();
        (&mut file)
            .take(api::FILE_WRITE_CHUNK as u64)
            .read_to_end(&mut chunk)?;
        // The first write also creates an empty file.
        if !chunk.is_empty() || total == 0 {
            call(Request::FileWrite {
                name: vm.to_owned(),
                path: path.clone(),
                data_base64: base64::engine::general_purpose::STANDARD.encode(&chunk),
                append: total > 0,
                admin,
            })
            .await?;
        }
        total += chunk.len() as u64;
        if chunk.len() < api::FILE_WRITE_CHUNK {
            return Ok(total);
        }
    }
}

/// Copies a guest file to the host in 8 MiB parts, into `<dst>.part` first
/// and renamed when complete, so a failure never clobbers `dst`. A
/// directory as `dst` gets the guest file's name.
async fn download<F, Fut>(call: &F, vm: &str, path: &str, dst: &str, admin: bool) -> Result<u64>
where
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    let mut target = PathBuf::from(dst);
    if target.is_dir() {
        let name = std::path::Path::new(path)
            .file_name()
            .context("the guest path has no file name")?;
        target.push(name);
    }
    let mut part = target.clone().into_os_string();
    part.push(".part");
    let part = PathBuf::from(part);
    let result = download_to(call, vm, path, &part, admin).await;
    match result {
        Ok(n) => {
            std::fs::rename(&part, &target)
                .with_context(|| format!("cannot write {}", target.display()))?;
            Ok(n)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

async fn download_to<F, Fut>(
    call: &F,
    vm: &str,
    path: &str,
    part: &std::path::Path,
    admin: bool,
) -> Result<u64>
where
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Result<Value>>,
{
    use base64::Engine;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(part)
        .with_context(|| format!("cannot create {}", part.display()))?;
    let mut offset = 0u64;
    loop {
        let v = call(Request::FileRead {
            name: vm.to_owned(),
            path: path.to_owned(),
            offset,
            max_bytes: Some(8 << 20),
            admin,
        })
        .await?;
        let chunk: api::FileData = serde_json::from_value(v)?;
        let data = base64::engine::general_purpose::STANDARD.decode(&chunk.data_base64)?;
        // A guest that claims more but sends nothing would loop forever.
        ensure!(
            !chunk.more || !data.is_empty(),
            "the guest sent no data for {path}"
        );
        offset += data.len() as u64;
        ensure!(
            offset <= MAX_DOWNLOAD,
            "{path} is larger than {} GiB; not copied",
            MAX_DOWNLOAD >> 30
        );
        out.write_all(&data)?;
        if !chunk.more {
            return Ok(offset);
        }
    }
}

/// `2 vCPU · 2 GiB · offline`, plus port forwards such as
/// ` · 127.0.0.1:8080→80`.
fn summary(vm: &VmInfo) -> String {
    let mut s = format!(
        "{} vCPU · {} · {}",
        vm.vcpus,
        mib(vm.memory_mib),
        serde_json::to_value(vm.net)
            .unwrap()
            .as_str()
            .unwrap_or("?")
    );
    for f in &vm.forwards {
        let host = std::net::SocketAddr::new(f.bind, f.host);
        s.push_str(&format!(" · {host}→{}", f.guest));
    }
    if vm.screens > 1 {
        s.push_str(&format!(" · {} screens", vm.screens));
    }
    s
}

fn mib(m: u64) -> String {
    if m.is_multiple_of(1024) {
        format!("{} GiB", m / 1024)
    } else {
        format!("{m} MiB")
    }
}

fn secs(ms: u64) -> String {
    format!("{:.1} s", ms as f64 / 1000.0)
}

/// `snapshot s1 taken (RAM, guest paused 2.2 s)`.
fn taken_line(t: &Taken) -> String {
    let what = match (t.ram, t.pause_ms) {
        (true, Some(p)) => format!("RAM, guest paused {}", secs(p)),
        (true, None) => "RAM".to_owned(),
        (false, _) => "disk only; the VM is stopped".to_owned(),
    };
    format!("snapshot {} taken ({what})", t.name)
}

/// `restored s1, running (guest agent back after 0.1 s)`.
fn restored_line(r: &Restored) -> String {
    let agent = match r.agent_ms {
        Some(ms) => format!(" (guest agent back after {})", secs(ms)),
        None if r.state == "running" => " (guest agent not answering yet)".to_owned(),
        None => String::new(),
    };
    format!("restored {}, {}{agent}", r.name, r.state)
}

/// How long ago, roughly: `42 s`, `5 min`, `3 h`, `2 d`.
fn ago(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs / 60),
        3600..86400 => format!("{} h", secs / 3600),
        _ => format!("{} d", secs / 86400),
    }
}

fn snaps_table(list: &[Snapshot], now: u64) -> String {
    use std::fmt::Write;
    if list.is_empty() {
        return "no snapshots; take one with `stallo snap <vm>`\n".to_owned();
    }
    let w = list.iter().map(|s| s.name.len()).max().unwrap_or(0).max(24);
    let mut out = format!(
        "{:<w$} {:>10} {:>9} {:>9}\n",
        "NAME", "TAKEN", "RAM", "UPTIME"
    );
    for s in list {
        let (ram, up) = if s.ram_bytes > 0 {
            (mib(s.ram_bytes >> 20), ago(s.vm_clock_ms / 1000))
        } else {
            ("-".to_owned(), "-".to_owned())
        };
        let taken = format!("{} ago", ago(now.saturating_sub(s.created)));
        let _ = writeln!(out, "{:<w$} {taken:>10} {ram:>9} {up:>9}", s.name);
    }
    out
}

/// `stallo new`'s (vcpus, memory MiB, disk GiB) for an image of `kind` and
/// `os` (`None`: unknown, as in `ImageInfo`): a desktop installed from an
/// ISO needs more than a cloud image, and Windows more still.
fn new_defaults(kind: Option<Kind>, os: Option<Os>) -> (u32, u64, u64) {
    match (kind, os) {
        (_, Some(Os::Windows)) => stallo::config::WINDOWS_MIN,
        (Some(Kind::Iso), _) => (2, 4096, 32),
        _ => (2, 2048, 20),
    }
}

/// `stallo images import`: opens the file with the user's own rights and
/// streams it to stallod, which never sees the path.
async fn import(
    socket: &std::path::Path,
    path: &std::path::Path,
    os: ImportOs,
    id: Option<String>,
    name: Option<String>,
) -> Result<()> {
    use stallo::images::{self, LOCAL_PREFIX};
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let meta = file.metadata()?;
    let size = meta.len();
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        size <= images::MAX_IMPORT_BYTES,
        "{} is larger than {} GiB",
        path.display(),
        images::MAX_IMPORT_BYTES >> 30
    );
    let id = match id {
        Some(id) if images::is_local(&id) => id,
        Some(id) => format!("{LOCAL_PREFIX}{id}"),
        None => images::local_id(&path.file_stem().unwrap_or_default().to_string_lossy()),
    };
    let name = name.unwrap_or_else(|| id.clone());
    let os = match os {
        ImportOs::Windows => images::Os::Windows,
        ImportOs::Linux => images::Os::Linux,
    };
    eprintln!(
        "importing {} ({}) as {id}...",
        path.display(),
        mib(size >> 20)
    );
    let request = Request::ImportIso { id, os, name, size };
    // `take`: a file that grows meanwhile sends `size` bytes all the same.
    let body = tokio::io::AsyncReadExt::take(tokio::fs::File::from_std(file), size);
    api::upload(
        socket,
        &Envelope {
            via: Via::Cli,
            request,
        },
        body,
    )
    .await?;
    Ok(())
}

fn images_table(images: &[ImageInfo]) -> String {
    let w = images.iter().map(|i| i.id.len()).fold(16, usize::max);
    let mut s = format!(
        "{:<w$} {:<14} {:>9}  {:<12} NOTES\n",
        "ID", "STATE", "SIZE", "TRUST"
    );
    for i in images {
        let state = if i.cached { "cached" } else { "not downloaded" };
        let size = i.size_bytes.map_or("-".into(), |b| mib(b >> 20));
        let trust = serde_json::to_value(i.trust).unwrap_or_default();
        let signed = i.sig_date.as_ref().map(|d| format!("signed {d}"));
        let notes = std::iter::once(i.name.as_str())
            .chain(signed.as_deref())
            .chain(i.notes.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("; ");
        s.push_str(&format!(
            "{:<w$} {:<14} {:>9}  {:<12} {notes}\n",
            i.id,
            state,
            size,
            trust.as_str().unwrap_or("-")
        ));
    }
    s
}

fn print_table(vms: &[VmInfo]) {
    if vms.is_empty() {
        println!("no VMs; create one with `stallo new`");
        return;
    }
    println!(
        "{:<20} {:<12} {:>4} {:>9} {:>6}  {:<8} {:<5} {:<3} GA",
        "NAME", "STATE", "CPUS", "MEMORY", "DISK", "NET", "AGENT", "UI"
    );
    for vm in vms {
        println!(
            "{:<20} {:<12} {:>4} {:>9} {:>5}G  {:<8} {:<5} {:<3} {}",
            vm.name,
            vm.state,
            vm.vcpus,
            mib(vm.memory_mib),
            vm.disk_gib,
            serde_json::to_value(vm.net)
                .unwrap()
                .as_str()
                .unwrap_or("?"),
            if vm.agent_control { "on" } else { "off" },
            if vm.ui { "on" } else { "off" },
            match vm.guest_agent {
                Some(true) => "up",
                Some(false) => "none",
                None => "-",
            }
        );
    }
}

/// Asks on a terminal; refuses without one (scripts must pass `--yes`).
fn confirm(question: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("refusing to delete without a terminal; pass --yes");
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        bail!("cancelled");
    }
    Ok(())
}

/// Parses `2G`, `1536M`, `512MiB` or a plain MiB count.
fn parse_mib(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().with_context(|| format!("invalid size {s:?}"))?;
    let factor = match unit.to_ascii_lowercase().as_str() {
        "" | "m" | "mb" | "mib" => 1,
        "g" | "gb" | "gib" => 1024,
        _ => bail!("invalid size {s:?}; use e.g. 2G or 1536M"),
    };
    n.checked_mul(factor).context("size too large")
}

/// Parses `20G`, `20GiB` or a plain GiB count.
fn parse_gib(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    ensure!(
        matches!(unit.to_ascii_lowercase().as_str(), "" | "g" | "gb" | "gib"),
        "invalid size {s:?}; use e.g. 20G"
    );
    num.parse()
        .with_context(|| format!("invalid size {s:?}; use e.g. 20G"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn mcp_http_args() {
        use clap::Parser;
        let parse = |a: &[&str]| super::Cli::try_parse_from(a);
        assert!(
            parse(&[
                "stallo",
                "mcp",
                "--http",
                "127.0.0.1:8765",
                "--token-file",
                "/t"
            ])
            .is_ok()
        );
        assert!(parse(&["stallo", "mcp", "--http", "127.0.0.1:8765"]).is_err());
        assert!(parse(&["stallo", "mcp", "--token-file", "/t"]).is_err());
        assert!(
            parse(&[
                "stallo",
                "mcp",
                "--http",
                "localhost:8765",
                "--token-file",
                "/t"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "stallo",
                "mcp",
                "--http",
                "127.0.0.1:8765",
                "--token-file",
                "/t",
                "install"
            ])
            .is_err()
        );
    }

    use super::*;

    #[test]
    fn snapshot_output() {
        let snap = |name: &str, ram_bytes, created, vm_clock_ms| Snapshot {
            name: name.into(),
            ram_bytes,
            created,
            vm_clock_ms,
        };
        let list = [
            snap("before-upgrade", 412 << 20, 1000, 754_000),
            snap("disk", 0, 9000, 0),
        ];
        assert_eq!(
            snaps_table(&list, 10_000),
            "NAME                          TAKEN       RAM    UPTIME\n\
             before-upgrade              2 h ago   412 MiB    12 min\n\
             disk                     16 min ago         -         -\n"
        );
        assert!(snaps_table(&[], 0).starts_with("no snapshots"));
        assert_eq!(ago(59), "59 s");
        assert_eq!(ago(86_400 * 3), "3 d");
        let t = Taken {
            name: "s1".into(),
            ram: true,
            pause_ms: Some(2210),
            ms: 2220,
        };
        assert_eq!(
            taken_line(&t),
            "snapshot s1 taken (RAM, guest paused 2.2 s)"
        );
        let t = Taken {
            ram: false,
            pause_ms: None,
            ..t
        };
        assert_eq!(
            taken_line(&t),
            "snapshot s1 taken (disk only; the VM is stopped)"
        );
        let r = Restored {
            name: "s1".into(),
            state: "running".into(),
            pause_ms: Some(2500),
            ms: 2600,
            agent_ms: Some(120),
        };
        assert_eq!(
            restored_line(&r),
            "restored s1, running (guest agent back after 0.1 s)"
        );
        let r = Restored {
            state: "stopped".into(),
            agent_ms: None,
            ..r
        };
        assert_eq!(restored_line(&r), "restored s1, stopped");
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_mib("2G").unwrap(), 2048);
        assert_eq!(parse_mib("1536M").unwrap(), 1536);
        assert_eq!(parse_mib("512MiB").unwrap(), 512);
        assert_eq!(parse_mib("4gib").unwrap(), 4096);
        assert_eq!(parse_mib("300").unwrap(), 300);
        assert!(parse_mib("2T").is_err());
        assert!(parse_mib("G").is_err());
        assert!(parse_mib("-1G").is_err());
        assert_eq!(parse_gib("20G").unwrap(), 20);
        assert_eq!(parse_gib("20").unwrap(), 20);
        assert!(parse_gib("20M").is_err());
        assert!(parse_gib("20bib").is_err());
        assert!(parse_gib("20B").is_err());
        assert_eq!(parse_gib("20GiB").unwrap(), 20);
    }

    #[test]
    fn defaults_per_image_kind() {
        let catalog = |id| {
            let e = stallo::images::find(id).unwrap();
            new_defaults(Some(e.kind), Some(e.os))
        };
        assert_eq!(catalog("ubuntu-26.04"), (2, 2048, 20));
        assert_eq!(catalog("fedora-44-workstation"), (2, 4096, 32));
        assert_eq!(catalog("ubuntu-26.04-desktop"), (2, 4096, 32));
        // An image the daemon does not describe: the cloud defaults.
        assert_eq!(new_defaults(None, None), (2, 2048, 20));
        // Windows: its minimums, from an ISO or not.
        for kind in [Some(Kind::Iso), None] {
            assert_eq!(new_defaults(kind, Some(Os::Windows)), (2, 4096, 64));
        }
    }

    #[test]
    fn images_columns() {
        let v = serde_json::json!([{"id": "ubuntu-26.04", "name": "Ubuntu", "cached": false,
            "os": "linux", "trust": "signed-sums", "size_bytes": 865115136,
            "sig_date": "2026-09-29", "notes": ["guest-agent packages not downloaded yet"]}]);
        let images: Vec<ImageInfo> = serde_json::from_value(v).unwrap();
        assert_eq!(
            images_table(&images),
            "ID               STATE               SIZE  TRUST        NOTES\n\
             ubuntu-26.04     not downloaded   825 MiB  signed-sums  Ubuntu; signed 2026-09-29; guest-agent packages not downloaded yet\n"
        );
        // What an older stallod sends.
        let old = serde_json::json!([{"id": "ubuntu-26.04", "name": "Ubuntu", "cached": true}]);
        let images: Vec<ImageInfo> = serde_json::from_value(old).unwrap();
        let table = images_table(&images);
        assert_eq!(
            table.lines().nth(1),
            Some("ubuntu-26.04     cached                 -  -            Ubuntu")
        );
        // A longer id widens the column.
        let long =
            serde_json::json!([{"id": "fedora-44-workstation", "name": "F", "cached": false}]);
        let images: Vec<ImageInfo> = serde_json::from_value(long).unwrap();
        assert_eq!(
            images_table(&images).lines().nth(1),
            Some("fedora-44-workstation not downloaded         -  -            F")
        );
    }

    /// A fake daemon holding one guest file.
    fn fake_guest(
        file: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        part: usize,
        lie: bool,
    ) -> impl Fn(Request) -> std::future::Ready<Result<Value>> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        move |r| {
            let mut f = file.lock().unwrap();
            std::future::ready(match r {
                Request::FileWrite {
                    data_base64,
                    append,
                    path,
                    ..
                } => {
                    assert!(!path.ends_with('/'));
                    if !append {
                        f.clear();
                    }
                    f.extend(b64.decode(data_base64).unwrap());
                    Ok(Value::Null)
                }
                Request::FileRead { path, offset, .. } if path == "/f" => {
                    let start = (offset as usize).min(f.len());
                    let end = (start + part).min(f.len());
                    let data = if lie { &[][..] } else { &f[start..end] };
                    Ok(serde_json::json!({"data_base64": b64.encode(data),
                        "size": data.len(), "more": lie || end < f.len()}))
                }
                _ => Err(anyhow::anyhow!("no such file")),
            })
        }
    }

    #[tokio::test]
    async fn copies_both_ways() {
        let dir = tempfile::tempdir().unwrap();
        let guest = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let call = fake_guest(guest.clone(), 1000, false);
        let src = dir.path().join("src");
        for len in [0, 1, api::FILE_WRITE_CHUNK, 2 * api::FILE_WRITE_CHUNK + 7] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            std::fs::write(&src, &data).unwrap();
            let n = upload(&call, src.to_str().unwrap(), "dev", "/f", false)
                .await
                .unwrap();
            assert_eq!(n as usize, len);
            assert_eq!(*guest.lock().unwrap(), data);
            // Down again in 1000-byte parts, into a directory.
            let back = dir.path().join("back");
            std::fs::create_dir_all(&back).unwrap();
            download(&call, "dev", "/f", back.to_str().unwrap(), false)
                .await
                .unwrap();
            assert_eq!(std::fs::read(back.join("f")).unwrap(), data);
        }
    }

    #[tokio::test]
    async fn download_failures_leave_the_target_alone() {
        let dir = tempfile::tempdir().unwrap();
        let keep = dir.path().join("keep");
        std::fs::write(&keep, b"precious").unwrap();
        let guest = std::sync::Arc::new(std::sync::Mutex::new(b"data".to_vec()));
        let call = fake_guest(guest.clone(), 1000, false);
        assert!(
            download(&call, "dev", "/missing", keep.to_str().unwrap(), false)
                .await
                .is_err()
        );
        // A guest that says "more" but sends nothing.
        let liar = fake_guest(guest, 1000, true);
        let err = download(&liar, "dev", "/f", keep.to_str().unwrap(), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no data"), "{err}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"precious");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no .part left"
        );
    }

    /// Uses a fake `claude` in a temporary PATH: the real Claude Code
    /// config is never touched.
    #[test]
    fn mcp_install_uses_claude_or_prints_json() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let exe = std::path::Path::new("/opt/stallo/bin/stallo");

        let out = mcp_install(exe, None, bin.as_os_str()).unwrap();
        assert!(out.contains("not installed"), "{out}");
        let json = &out[out.find('{').unwrap()..];
        let v: Value = serde_json::from_str(json).unwrap();
        assert_eq!(
            v["mcpServers"]["stallo"]["command"],
            "/opt/stallo/bin/stallo"
        );
        assert_eq!(
            v["mcpServers"]["stallo"]["args"],
            serde_json::json!(["mcp"])
        );

        let log = dir.path().join("args");
        let fake = bin.join("claude");
        std::fs::write(
            &fake,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = std::path::Path::new("/run/x/api.sock");
        // A script just written can be "busy" if another test thread forked
        // meanwhile (ETXTBSY): retry.
        let run = |sock| {
            for _ in 0..20 {
                match mcp_install(exe, sock, bin.as_os_str()) {
                    Err(e) if format!("{e:#}").contains("busy") => {
                        std::thread::sleep(std::time::Duration::from_millis(50))
                    }
                    r => return r,
                }
            }
            panic!("text file stays busy")
        };
        run(Some(sock)).unwrap();
        let args = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            [
                "mcp",
                "add",
                "--scope",
                "user",
                "stallo",
                "--",
                "/opt/stallo/bin/stallo",
                "--socket",
                "/run/x/api.sock",
                "mcp"
            ]
        );

        std::fs::write(&fake, "#!/bin/sh\nexit 3\n").unwrap();
        assert!(run(None).is_err());

        // A relative PATH entry is never searched; a non-executable file is
        // not a program.
        let out = mcp_install(exe, None, std::ffi::OsStr::new("bin:.")).unwrap();
        assert!(out.contains("not installed"));
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            mcp_install(exe, None, bin.as_os_str())
                .unwrap()
                .contains("not installed")
        );
    }

    #[test]
    fn guest_paths() {
        assert_eq!(guest_path("dev:/tmp/a"), Some(("dev", "/tmp/a")));
        assert_eq!(guest_path("dev:/a:b"), Some(("dev", "/a:b")));
        for host in ["./a", "/tmp/dev:/x", "dev:relative", "Dev:/x", "a"] {
            assert_eq!(guest_path(host), None, "{host}");
        }
    }

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let c = Cli::try_parse_from(["stallo", "exec", "dev", "--", "uname", "-a"]).unwrap();
        assert!(matches!(c.command, Cmd::Exec { ref argv, .. } if argv == &["uname", "-a"]));
        let set = |a: &[&str]| Cli::try_parse_from([&["stallo", "set", "dev"], a].concat());
        let c = set(&["--cpus", "4", "--mem", "4G"]).unwrap();
        assert!(matches!(
            c.command,
            Cmd::Set {
                vnc: None,
                cpus: Some(4),
                mem: Some(4096),
                ..
            }
        ));
        let c = set(&["--ui", "on"]).unwrap();
        assert!(matches!(
            c.command,
            Cmd::Set {
                ui: Some(OnOff::On),
                vnc: None,
                ..
            }
        ));
        assert!(set(&["--ui", "maybe"]).is_err());
        let c = Cli::try_parse_from(["stallo", "ui", "dev", "--find", "Save"]).unwrap();
        assert!(matches!(c.command, Cmd::Ui { find: Some(ref f), all: false, .. } if f == "Save"));
        assert!(Cli::try_parse_from(["stallo", "ui", "dev", "--find", "x", "--all"]).is_err());
        let c = Cli::try_parse_from(["stallo", "ui", "dev", "--install"]).unwrap();
        assert!(matches!(c.command, Cmd::Ui { install: true, .. }));
        assert!(Cli::try_parse_from(["stallo", "ui", "dev", "--install", "--all"]).is_err());
        let c = set(&["--vnc", "on"]).unwrap();
        assert!(matches!(
            c.command,
            Cmd::Set {
                vnc: Some(OnOff::On),
                cpus: None,
                mem: None,
                ..
            }
        ));
        assert!(set(&["--mem", "1G", "--vnc", "off"]).is_ok());
        let c = set(&["--cdrom", "eject", "--vnc", "on"]).unwrap();
        assert!(matches!(
            c.command,
            Cmd::Set {
                cdrom: Some(ref c),
                vnc: Some(OnOff::On),
                ..
            } if c == "eject"
        ));
        assert!(set(&["--cdrom", "fedora-44-workstation"]).is_ok());
        let c = set(&["--net", "internet"]).unwrap();
        assert!(matches!(
            c.command,
            Cmd::Set {
                net: Some(Net::Internet),
                ..
            }
        ));
        assert!(set(&["--net", "lan"]).is_err());
        assert!(set(&["--cdrom"]).is_err());
        assert!(set(&[]).is_err(), "at least one setting");
        assert!(set(&["--mem", "2T"]).is_err());
        let c = Cli::try_parse_from(["stallo", "new", "dev", "--vnc"]).unwrap();
        assert!(matches!(c.command, Cmd::New { vnc: true, .. }));
        let c = Cli::try_parse_from(["stallo", "new", "dev"]).unwrap();
        assert!(matches!(c.command, Cmd::New { vnc: false, .. }));
    }

    #[test]
    fn guest_text_cannot_drive_the_terminal() {
        assert_eq!(
            terminal_text("exec failed: \u{1b}]0;owned\u{7}bad\u{202e}txt\nsecond\rline"),
            "exec failed: ]0;ownedbadtxt\nsecondline"
        );
    }
}
