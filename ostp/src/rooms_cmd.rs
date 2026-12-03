//! `ostp rooms`: the `rooms` section of the server config.
//!
//! A room is a private IPv4 network between chosen users (two friends and a
//! game that one of them hosts, a LAN party). Nothing exists until it is
//! written here; nothing is turned on for anyone. Every change is validated,
//! the previous config is kept in `config.json.bak`, and a running server
//! applies it by itself within a few seconds (it watches the file): no
//! restart. Rooms made by users (`ostp rooms users on`) live in the server's
//! state file; `list` shows them, `delete` removes one through the running
//! server.

use anyhow::{anyhow, bail, Result};
use colored::Colorize;
use std::collections::HashMap;
use std::path::Path;

use crate::cert_cmd::{read_json, save_json};
use ostp_core::access_keys::AccessKeyEntry;
use ostp_server::api::UserMeta;
use ostp_server::rooms::{member_matches, RoomHub, RoomsConfig};

#[derive(clap::Subcommand, Debug)]
pub enum RoomsAction {
    /// Show every room (the owner's, and the ones users made, hidden ones included), who is in them, and the bans (also the default)
    List,
    /// Create a room of the owner
    Add {
        /// Name of the room (what members give to `--room`), e.g. factorio
        name: String,
        /// Limit what may pass between members, e.g. udp/34197, tcp/25565, icmp (repeat for more). Without it everything passes
        #[arg(long = "port")]
        ports: Vec<String>,
        /// A user who may join without a password: its name or sub_id (repeat for more)
        #[arg(long = "member")]
        members: Vec<String>,
        /// Anyone with a valid key who knows a password may join (asked, not echoed)
        #[arg(long)]
        password: bool,
        /// Show the room in every user's list
        #[arg(long)]
        listed: bool,
    },
    /// Delete a room of the owner (its members who are in it now are told)
    Remove { name: String },
    /// Delete a room a user made (its members are told); a running server does it within seconds
    Delete { name: String },
    /// Who may join a room without a password
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Replace the ports a room lets pass (none: everything passes)
    Ports {
        room: String,
        /// udp/34197, tcp/25565, icmp and so on
        ports: Vec<String>,
    },
    /// Set the password of a room of the owner (asked, not echoed), or remove it
    Password {
        room: String,
        /// Remove the password: only the members may join
        #[arg(long)]
        remove: bool,
    },
    /// Show a room of the owner in every user's list, or not
    Listed {
        room: String,
        /// on or off
        state: OnOff,
    },
    /// Let users make rooms (and join them with a password), or stop it: off removes the rooms of users, after telling their members
    Users { state: OnOff },
    /// Forbid a user every room action: it cannot make, join or list rooms, and the app does not offer them
    Ban { user: String },
    /// Allow a banned user rooms again
    Unban { user: String },
    /// Change the room network (default 10.88.0.0/16); members get new addresses
    Subnet { subnet: String },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnOff {
    On,
    Off,
}

#[derive(clap::Subcommand, Debug)]
pub enum MemberAction {
    /// Let a user join a room
    Add { room: String, user: String },
    /// Take a user out of a room
    Remove { room: String, user: String },
}

/// The users of the config, as the server resolves a member against them.
fn users(v: &serde_json::Value) -> HashMap<String, UserMeta> {
    v.get("access_keys")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| serde_json::from_value::<AccessKeyEntry>(e.clone()).ok())
        .map(|e| {
            let meta = UserMeta {
                name: e.name(),
                limit_bytes: e.limit(),
                max_devices: e.max_devices(),
                expires_at: e.expires_at(),
                sub_id: e.sub_id(),
            };
            (e.key(), meta)
        })
        .collect()
}

fn check_user(users: &HashMap<String, UserMeta>, id: &str) -> Result<()> {
    let n = users.values().filter(|m| member_matches(id, m.name.as_deref(), m.sub_id.as_deref())).count();
    match n {
        1 => Ok(()),
        0 => bail!("no user is called \"{id}\": give a user's name or sub_id (see `ostp manage users`)"),
        _ => bail!("more than one user is called \"{id}\": give the sub_id of the one you mean"),
    }
}

fn load(config_path: &Path) -> Result<(serde_json::Value, RoomsConfig)> {
    let v = read_json(config_path)?;
    let cfg = RoomsConfig::from_value(v.get("rooms")).map_err(|e| anyhow!(e))?;
    Ok((v, cfg))
}

fn save(config_path: &Path, mut v: serde_json::Value, cfg: &RoomsConfig) -> Result<()> {
    cfg.validate().map_err(|e| anyhow!(e))?;
    v["rooms"] = serde_json::to_value(cfg)?;
    save_json(config_path, &v)?;
    println!(
        "  {} Saved {} (previous: {}). A running server applies it within a few seconds; no restart.",
        "✓".green(),
        config_path.display(),
        config_path.with_extension("json.bak").display()
    );
    Ok(())
}

fn state_path(config_path: &Path) -> std::path::PathBuf {
    config_path.parent().unwrap_or_else(|| Path::new(".")).join(ostp_server::rooms::STATE_FILE)
}

fn list(config_path: &Path) -> Result<()> {
    let (v, cfg) = load(config_path)?;
    let stored = ostp_server::rooms::read_stored(&state_path(config_path));
    println!("  Room network: {}", cfg.subnet.bold());
    println!(
        "  Rooms made by users: {}",
        if cfg.user_rooms { "on (ostp rooms users off to stop)".green().to_string() } else { "off (ostp rooms users on to allow)".to_string() }
    );
    if cfg.list.is_empty() && stored.is_empty() {
        println!("\n  No rooms. A server has none unless you create one or let users:");
        println!("    {}", "ostp rooms add factorio --member alice --member bob".bold());
        println!("    {}", "ostp rooms users on".bold());
    }
    let hub = RoomHub::new(None);
    let warnings = hub.apply(&cfg, &users(&v)).map_err(|e| anyhow!(e))?;
    for room in hub.snapshot().into_iter().filter(|r| r.origin == "config") {
        let mut tags = vec![if room.ports.is_empty() { "all ports".to_string() } else { room.ports.join(", ") }];
        if room.has_password {
            tags.push("password".into());
        }
        tags.push(if room.listed { "listed".into() } else { "hidden".into() });
        println!("\n  {}  ({})", room.name.bold(), tags.join("; "));
        let cfg_room = cfg.list.iter().find(|r| r.name.eq_ignore_ascii_case(&room.name));
        for id in cfg_room.map(|r| r.members.as_slice()).unwrap_or(&[]) {
            match room.members.iter().find(|m| &m.entry == id) {
                Some(m) => println!("    {:<16} {}", m.address, id),
                None => println!("    {:<16} {} {}", "-", id, "(no such user)".yellow()),
            }
        }
        if cfg_room.is_some_and(|r| r.members.is_empty()) && !room.has_password {
            println!("    no members yet: ostp rooms member add {} <user>", room.name);
        }
    }
    if !stored.is_empty() {
        println!("\n  Rooms made by users (a server that runs shows who is online in the panel):");
        for r in &stored {
            println!(
                "    {:<32} {} members, {}, idle {} h",
                r.name.bold().to_string(),
                r.members,
                if r.listed { "listed" } else { "hidden" },
                r.idle_hours
            );
        }
        println!("  Delete one: ostp rooms delete <name>");
    }
    if !cfg.banned.is_empty() {
        println!("\n  Banned from rooms: {}", cfg.banned.join(", ").red());
    }
    for w in warnings {
        println!("  {} {w}", "!".yellow());
    }
    println!("\n  A member joins from the app's Rooms page, or with `ostp connect <link> --room <name> --nick <your name>` (TUN mode).");
    Ok(())
}

fn ask_password() -> Result<String> {
    crate::panel_cmd::read_new_password()
}

pub fn run(action: Option<RoomsAction>, config_path: &Path) -> Result<()> {
    let action = action.unwrap_or(RoomsAction::List);
    // One command, one edit of the file.
    let _lock = (!matches!(action, RoomsAction::List | RoomsAction::Delete { .. })).then(|| ostp_server::config_io::lock_config(config_path));
    match action {
        RoomsAction::List => list(config_path),
        RoomsAction::Add { name, ports, members, password, listed } => {
            let (v, mut cfg) = load(config_path)?;
            let known = users(&v);
            for m in &members {
                check_user(&known, m)?;
            }
            let hash = if password { Some(ostp_server::password::hash(&ask_password()?)) } else { None };
            cfg.add_room(&name, ports, members, hash, listed).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)?;
            println!("  Room {} created. Members join with: {}", name.bold(), format!("ostp connect <link> --room {name} --nick <name>").bold());
            Ok(())
        }
        RoomsAction::Remove { name } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.remove_room(&name).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Delete { name } => {
            let (_, cfg) = load(config_path)?;
            if cfg.list.iter().any(|r| r.name.eq_ignore_ascii_case(&name)) {
                bail!("\"{name}\" is a room of the config: remove it with `ostp rooms remove {name}`");
            }
            let stored = ostp_server::rooms::read_stored(&state_path(config_path));
            if !stored.iter().any(|r| r.name.eq_ignore_ascii_case(&name)) {
                bail!("no room \"{name}\" made by a user (see `ostp rooms`)");
            }
            let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
            let line = serde_json::json!({ "op": "delete", "room": name }).to_string();
            let file = dir.join(ostp_server::rooms::REQUESTS_FILE);
            let mut text = std::fs::read_to_string(&file).unwrap_or_default();
            text.push_str(&line);
            text.push('\n');
            std::fs::write(&file, text)?;
            println!("  {} Asked the server to delete \"{name}\": its members are told, and it is gone within a few seconds.", "✓".green());
            println!("  A server that is not running does not see the request until it starts; the room comes back with the state file otherwise.");
            Ok(())
        }
        RoomsAction::Member { action } => {
            let (v, mut cfg) = load(config_path)?;
            match action {
                MemberAction::Add { room, user } => {
                    check_user(&users(&v), &user)?;
                    cfg.add_member(&room, &user).map_err(|e| anyhow!(e))?;
                }
                MemberAction::Remove { room, user } => cfg.remove_member(&room, &user).map_err(|e| anyhow!(e))?,
            }
            save(config_path, v, &cfg)
        }
        RoomsAction::Ports { room, ports } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.set_ports(&room, ports).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Password { room, remove } => {
            let (v, mut cfg) = load(config_path)?;
            let hash = if remove { None } else { Some(ostp_server::password::hash(&ask_password()?)) };
            cfg.set_password(&room, hash).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Listed { room, state } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.set_listed(&room, state == OnOff::On).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Users { state } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.user_rooms = state == OnOff::On;
            save(config_path, v, &cfg)?;
            if state == OnOff::Off {
                println!("  The rooms users made are removed, after their members are told.");
            }
            Ok(())
        }
        RoomsAction::Ban { user } => {
            let (v, mut cfg) = load(config_path)?;
            check_user(&users(&v), &user)?;
            cfg.ban(&user).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)?;
            println!("  {user} can do nothing with rooms now; if it is in one, it is taken out and the others see it leave.");
            Ok(())
        }
        RoomsAction::Unban { user } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.unban(&user).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Subnet { subnet } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.subnet = subnet;
            save(config_path, v, &cfg)
        }
    }
}
