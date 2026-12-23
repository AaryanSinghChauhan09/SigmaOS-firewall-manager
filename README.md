# SigmaOS-firewall-manager

Firewall and network policy management for SigmaOS.

## Features

- **Rules**: Allow/deny/log/reject by protocol, direction, source, destination, port, zone
- **Priority Ordering**: Rules evaluated in priority order
- **Zones**: public, private, trusted, custom zones with per-zone default policies
- **Evaluation**: Packet evaluation against rules with zone defaults
- **Enable/Disable**: Per-rule and global firewall control
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/firewall-manager.json`

## CLI

```
sigmaos-firewall-manager add <id> <action> <direction> <protocol> <dest> <port> <zone>
sigmaos-firewall-manager remove <id>
sigmaos-firewall-manager list [zone]
sigmaos-firewall-manager get <id>
sigmaos-firewall-manager enable <id>
sigmaos-firewall-manager disable <id>
sigmaos-firewall-manager evaluate <zone> <dir> <proto> <port> <src>
sigmaos-firewall-manager default-policy <zone> <action>
sigmaos-firewall-manager zones
sigmaos-firewall-manager add-zone <zone>
sigmaos-firewall-manager stats
sigmaos-firewall-manager path
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-network-config](https://github.com/AaryanSinghChauhan09/SigmaOS-network-config) — SigmaOS network configuration for hosts, DNS, and network interfaces
- [SigmaOS-web-proxy](https://github.com/AaryanSinghChauhan09/SigmaOS-web-proxy) — SigmaOS web proxy manager
- [SigmaOS-seccomp](https://github.com/AaryanSinghChauhan09/SigmaOS-seccomp) — Seccomp syscall filter profile management

## Depends on

- [SigmaOS-system](https://github.com/AaryanSinghChauhan09/SigmaOS-system) — Base system orchestration, process supervision, and resource management
