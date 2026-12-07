use sigmaos_firewall_manager::{Direction, FirewallManager, FirewallRule, Protocol, RuleAction};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/firewall-manager.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/firewall-manager.json"))
}

fn parse_action(s: &str) -> RuleAction {
    match s {
        "allow" => RuleAction::Allow,
        "deny" => RuleAction::Deny,
        "log" => RuleAction::Log,
        "reject" => RuleAction::Reject,
        _ => RuleAction::Deny,
    }
}

fn parse_protocol(s: &str) -> Protocol {
    match s {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        _ => Protocol::Any,
    }
}

fn parse_direction(s: &str) -> Direction {
    match s {
        "in" | "inbound" => Direction::Inbound,
        "out" | "outbound" => Direction::Outbound,
        _ => Direction::Both,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  add <id> <action> <direction> <protocol> <dest> <port> <zone>");
        eprintln!("  remove <id>                Remove rule");
        eprintln!("  list [zone]                List rules");
        eprintln!("  get <id>                   Show rule");
        eprintln!("  enable <id>                Enable rule");
        eprintln!("  disable <id>               Disable rule");
        eprintln!("  evaluate <zone> <dir> <proto> <port> <src>");
        eprintln!("  default-policy <zone> <action>");
        eprintln!("  zones                      List zones");
        eprintln!("  add-zone <zone>            Add zone");
        eprintln!("  stats                      Show statistics");
        eprintln!("  path                       Show state path");
        process::exit(1);
    }

    let mut mgr = FirewallManager::new(state_path())?;

    match args[1].as_str() {
        "add" => {
            if args.len() < 8 {
                eprintln!(
                    "Usage: {} add <id> <action> <direction> <protocol> <dest> <port> <zone>",
                    args[0]
                );
                process::exit(1);
            }
            let rule = FirewallRule::new(
                args[2].clone(),
                parse_action(&args[3]),
                parse_direction(&args[4]),
                parse_protocol(&args[5]),
                args[6].clone(),
                args[7].clone(),
                args.get(8).cloned().unwrap_or_else(|| "public".to_string()),
            )?;
            mgr.add_rule(rule)?;
            mgr.save()?;
            println!("Rule added");
        }
        "remove" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove <id>", args[0]);
                process::exit(1);
            }
            mgr.remove_rule(&args[2])?;
            mgr.save()?;
            println!("Rule removed");
        }
        "list" => {
            let zone = args.get(2).map(|s| s.as_str());
            for r in mgr.list_rules(zone) {
                println!(
                    "{} [{:?}] {} -> {}:{} {} {}",
                    r.id,
                    r.action,
                    r.source,
                    r.destination,
                    r.dest_port,
                    r.zone,
                    if r.enabled { "enabled" } else { "disabled" }
                );
            }
        }
        "get" => {
            if args.len() < 3 {
                eprintln!("Usage: {} get <id>", args[0]);
                process::exit(1);
            }
            match mgr.get_rule(&args[2]) {
                Some(r) => println!("{}", serde_json::to_string_pretty(r)?),
                None => {
                    eprintln!("Rule not found");
                    process::exit(1);
                }
            }
        }
        "enable" | "disable" => {
            if args.len() < 3 {
                eprintln!("Usage: {} {} <id>", args[0], args[1]);
                process::exit(1);
            }
            mgr.set_rule_enabled(&args[2], args[1] == "enable")?;
            mgr.save()?;
            println!(
                "Rule {}",
                if args[1] == "enable" {
                    "enabled"
                } else {
                    "disabled"
                }
            );
        }
        "evaluate" => {
            if args.len() < 7 {
                eprintln!(
                    "Usage: {} evaluate <zone> <dir> <proto> <port> <src>",
                    args[0]
                );
                process::exit(1);
            }
            let action = mgr.evaluate(
                &args[2],
                parse_direction(&args[3]),
                parse_protocol(&args[4]),
                &args[5],
                &args[6],
            );
            println!("{:?}", action);
        }
        "default-policy" => {
            if args.len() < 4 {
                eprintln!("Usage: {} default-policy <zone> <action>", args[0]);
                process::exit(1);
            }
            mgr.set_default_policy(&args[2], parse_action(&args[3]));
            mgr.save()?;
            println!("Default policy set");
        }
        "zones" => {
            for z in mgr.list_zones() {
                println!("{}", z);
            }
        }
        "add-zone" => {
            if args.len() < 3 {
                eprintln!("Usage: {} add-zone <zone>", args[0]);
                process::exit(1);
            }
            mgr.add_zone(args[2].clone());
            mgr.save()?;
            println!("Zone added");
        }
        "stats" => {
            println!("Firewall Statistics:");
            println!("  Total rules: {}", mgr.rules.len());
            println!("  Enabled rules: {}", mgr.enabled_rule_count());
            println!("  Zones: {}", mgr.list_zones().len());
            println!("  Enabled: {}", mgr.enabled);
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
