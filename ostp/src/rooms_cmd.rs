//! `ostp rooms`: the `rooms` section of the server config.
//!
//! A room is a private UDP network between chosen users (two friends and a
//! game that one of them hosts). Nothing exists until it is written here;
//! nothing is turned on for anyone. Every change is validated, the previous
//! config is kept in `config.json.bak`, and a running server applies it by
//! itself within a few seconds (it watches the file): no restart.

use anyhow::{anyhow, bail, Result};
use colored::Colorize;
use std::collections::HashMap;
use std::path::Path;

use crate::cert_cmd::{read_json, save_json};
use ostp_core::access_keys::AccessKeyEntry;
use ostp_server::api::UserMeta;
use ostp_server::rooms::{member_matches, RoomTable, RoomsConfig};

#[derive(clap::Subcommand, Debug)]
pub enum RoomsAction {
    /// Show the rooms, their ports and which address each member gets (also the default)
    List,
    /// Create a room
    Add {
        /// Name of the room (what members give to `--room`), e.g. factorio
        name: String,
        /// What may pass between members, e.g. udp/34197 (repeat for more)
        #[arg(long = "port", required = true)]
        ports: Vec<String>,
        /// A user who may join: its name or sub_id (repeat for more)
        #[arg(long = "member")]
        members: Vec<String>,
    },
    /// Delete a room (its members who are in it now are told)
    Remove { name: String },
    /// Who may join a room
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Replace the ports of a room
    Ports {
        room: String,
        /// udp/34197 and so on
        #[arg(required = true)]
        ports: Vec<String>,
    },
    /// Change the room network (default 10.88.0.0/16); members get new addresses
    Subnet { subnet: String },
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

fn check_member(users: &HashMap<String, UserMeta>, id: &str) -> Result<()> {
    let n = users.values().filter(|m| member_matches(id, m.name.as_deref(), m.sub_id.as_deref())).count();
    match n {
        1 => Ok(()),
        0 => bail!("no user is called \"{id}\": a member is a user's name or sub_id (see `ostp manage users`)"),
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

fn list(config_path: &Path) -> Result<()> {
    let (v, cfg) = load(config_path)?;
    if cfg.list.is_empty() {
        println!("  No rooms. A server has none unless you create one:");
        println!("    {}", "ostp rooms add factorio --port udp/34197 --member alice --member bob".bold());
        return Ok(());
    }
    let (table, warnings) = RoomTable::build(&cfg, &users(&v)).map_err(|e| anyhow!(e))?;
    println!("  Room network: {}", cfg.subnet.bold());
    for room in &cfg.list {
        println!("\n  {}  ({})", room.name.bold(), room.ports.join(", "));
        let addrs = table.addresses(&room.name);
        if room.members.is_empty() {
            println!("    no members yet: ostp rooms member add {} <user>", room.name);
        }
        for id in &room.members {
            match addrs.iter().find(|(entry, _, _)| entry == id) {
                Some((_, name, addr)) => println!("    {addr:<16} {name}"),
                None => println!("    {:<16} {} {}", "-", id, "(no such user)".yellow()),
            }
        }
    }
    for w in warnings {
        println!("  {} {w}", "!".yellow());
    }
    println!("\n  A member joins with `ostp connect <link> --room <name>` (or \"rooms\": [\"<name>\"] in its client config).");
    println!("  Joiners connect to the host's room address, e.g. the Factorio multiplayer address.");
    Ok(())
}

pub fn run(action: Option<RoomsAction>, config_path: &Path) -> Result<()> {
    let action = action.unwrap_or(RoomsAction::List);
    // One command, one edit of the file.
    let _lock = (!matches!(action, RoomsAction::List)).then(|| ostp_server::config_io::lock_config(config_path));
    match action {
        RoomsAction::List => list(config_path),
        RoomsAction::Add { name, ports, members } => {
            let (v, mut cfg) = load(config_path)?;
            let known = users(&v);
            for m in &members {
                check_member(&known, m)?;
            }
            cfg.add_room(&name, ports, members).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)?;
            println!("  Room {} created. Members join with: {}", name.bold(), format!("ostp connect <link> --room {name}").bold());
            Ok(())
        }
        RoomsAction::Remove { name } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.remove_room(&name).map_err(|e| anyhow!(e))?;
            save(config_path, v, &cfg)
        }
        RoomsAction::Member { action } => {
            let (v, mut cfg) = load(config_path)?;
            match action {
                MemberAction::Add { room, user } => {
                    check_member(&users(&v), &user)?;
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
        RoomsAction::Subnet { subnet } => {
            let (v, mut cfg) = load(config_path)?;
            cfg.subnet = subnet;
            save(config_path, v, &cfg)
        }
    }
}
