//! SigmaOS firewall-manager — firewall and network policy management.
//!
//! Manages firewall rules (allow/deny by source, destination, port,
//! protocol), zones, and default policies with persistence.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Rule not found: {0}")]
    RuleNotFound(String),
    #[error("Zone not found: {0}")]
    ZoneNotFound(String),
    #[error("Invalid rule: {0}")]
    InvalidRule(String),
}

/// Action for a firewall rule.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum RuleAction {
    Allow,
    Deny,
    Log,
    Reject,
}

/// Network protocol.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// Direction of traffic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
    Both,
}

/// A single firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Unique rule ID.
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Rule priority (lower = evaluated first).
    pub priority: i32,
    /// Action when rule matches.
    pub action: RuleAction,
    /// Direction of traffic.
    pub direction: Direction,
    /// Protocol.
    pub protocol: Protocol,
    /// Source address/CIDR ("*" = any).
    pub source: String,
    /// Destination address/CIDR ("*" = any).
    pub destination: String,
    /// Source port range ("*" = any).
    pub source_port: String,
    /// Destination port range ("*" = any).
    pub dest_port: String,
    /// Zone this rule applies to.
    pub zone: String,
    /// Whether rule is enabled.
    pub enabled: bool,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

impl FirewallRule {
    /// Creates a new rule with defaults.
    pub fn new(
        id: String,
        action: RuleAction,
        direction: Direction,
        protocol: Protocol,
        destination: String,
        dest_port: String,
        zone: String,
    ) -> Result<Self, FirewallError> {
        if id.is_empty() || zone.is_empty() {
            return Err(FirewallError::InvalidRule("id and zone required".into()));
        }
        Ok(Self {
            id,
            description: String::new(),
            priority: 100,
            action,
            direction,
            protocol,
            source: "*".to_string(),
            destination,
            source_port: "*".to_string(),
            dest_port,
            zone,
            enabled: true,
            created_at: Utc::now(),
        })
    }

    /// Sets description.
    pub fn set_description(&mut self, desc: String) {
        self.description = desc;
    }

    /// Sets priority.
    pub fn set_priority(&mut self, priority: i32) {
        self.priority = priority;
    }
}

/// Firewall state.
pub struct FirewallManager {
    /// Rules keyed by ID.
    pub rules: HashMap<String, FirewallRule>,
    /// Rule ordering by priority.
    pub rule_order: Vec<String>,
    /// Default policy per zone.
    pub default_policies: HashMap<String, RuleAction>,
    /// Known zones.
    pub zones: Vec<String>,
    /// Whether firewall is enabled globally.
    pub enabled: bool,
    /// State file path.
    pub state_path: PathBuf,
}

impl FirewallManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, FirewallError> {
        let mut rules = HashMap::new();
        let mut rule_order = Vec::new();
        let mut default_policies = HashMap::new();
        let mut zones = vec![
            "public".to_string(),
            "private".to_string(),
            "trusted".to_string(),
        ];
        let mut enabled = true;

        if state_path.exists() {
            #[derive(Deserialize)]
            struct Persist {
                rules: Vec<FirewallRule>,
                rule_order: Vec<String>,
                default_policies: HashMap<String, RuleAction>,
                zones: Vec<String>,
                enabled: bool,
            }
            let content = fs::read_to_string(&state_path)?;
            if let Ok(p) = serde_json::from_str::<Persist>(&content) {
                for r in p.rules {
                    rules.insert(r.id.clone(), r);
                }
                rule_order = p.rule_order;
                default_policies = p.default_policies;
                zones = p.zones;
                enabled = p.enabled;
            }
        }

        Ok(Self {
            rules,
            rule_order,
            default_policies,
            zones,
            enabled,
            state_path,
        })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), FirewallError> {
        #[derive(Serialize)]
        struct Persist<'a> {
            rules: Vec<&'a FirewallRule>,
            rule_order: &'a [String],
            default_policies: &'a HashMap<String, RuleAction>,
            zones: &'a [String],
            enabled: bool,
        }
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let p = Persist {
            rules: self
                .rule_order
                .iter()
                .filter_map(|id| self.rules.get(id))
                .collect(),
            rule_order: &self.rule_order,
            default_policies: &self.default_policies,
            zones: &self.zones,
            enabled: self.enabled,
        };
        fs::write(&self.state_path, serde_json::to_string_pretty(&p)?)?;
        Ok(())
    }

    /// Adds a rule.
    pub fn add_rule(&mut self, rule: FirewallRule) -> Result<(), FirewallError> {
        if self.rules.contains_key(&rule.id) {
            return Err(FirewallError::InvalidRule(format!(
                "rule {} exists",
                rule.id
            )));
        }
        if !self.zones.contains(&rule.zone) {
            return Err(FirewallError::ZoneNotFound(rule.zone.clone()));
        }
        let id = rule.id.clone();
        self.rules.insert(id.clone(), rule);
        self.rule_order.push(id);
        self.sort_rules();
        Ok(())
    }

    /// Removes a rule.
    pub fn remove_rule(&mut self, id: &str) -> Result<(), FirewallError> {
        if self.rules.remove(id).is_none() {
            return Err(FirewallError::RuleNotFound(id.to_string()));
        }
        self.rule_order.retain(|r| r != id);
        Ok(())
    }

    /// Gets a rule by ID.
    pub fn get_rule(&self, id: &str) -> Option<&FirewallRule> {
        self.rules.get(id)
    }

    /// Enables or disables a rule.
    pub fn set_rule_enabled(&mut self, id: &str, enabled: bool) -> Result<(), FirewallError> {
        let rule = self
            .rules
            .get_mut(id)
            .ok_or_else(|| FirewallError::RuleNotFound(id.to_string()))?;
        rule.enabled = enabled;
        Ok(())
    }

    /// Lists rules, optionally filtered by zone.
    pub fn list_rules(&self, zone: Option<&str>) -> Vec<&FirewallRule> {
        self.rules
            .values()
            .filter(|r| zone.map_or(true, |z| r.zone == z))
            .collect()
    }

    /// Evaluates a packet against rules. Returns first matching action
    /// or the zone's default policy.
    pub fn evaluate(
        &self,
        zone: &str,
        direction: Direction,
        protocol: Protocol,
        dest_port: &str,
        source: &str,
    ) -> RuleAction {
        for id in &self.rule_order {
            let rule = match self.rules.get(id) {
                Some(r) => r,
                None => continue,
            };
            if !rule.enabled || rule.zone != zone {
                continue;
            }
            if rule.direction != Direction::Both && rule.direction != direction {
                continue;
            }
            if rule.protocol != Protocol::Any && rule.protocol != protocol {
                continue;
            }
            if rule.source != "*" && rule.source != source {
                continue;
            }
            if rule.dest_port != "*" && rule.dest_port != dest_port {
                continue;
            }
            return rule.action;
        }
        self.default_policies
            .get(zone)
            .copied()
            .unwrap_or(RuleAction::Deny)
    }

    /// Sets the default policy for a zone.
    pub fn set_default_policy(&mut self, zone: &str, action: RuleAction) {
        self.default_policies.insert(zone.to_string(), action);
    }

    /// Adds a zone.
    pub fn add_zone(&mut self, zone: String) {
        if !self.zones.contains(&zone) {
            self.zones.push(zone);
        }
    }

    /// Lists zones.
    pub fn list_zones(&self) -> &[String] {
        &self.zones
    }

    /// Returns enabled rule count.
    pub fn enabled_rule_count(&self) -> usize {
        self.rules.values().filter(|r| r.enabled).count()
    }

    /// Sorts rules by priority (stable).
    fn sort_rules(&mut self) {
        self.rule_order
            .sort_by_key(|id| self.rules.get(id).map(|r| r.priority).unwrap_or(i32::MAX));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn rule(id: &str, action: RuleAction) -> FirewallRule {
        FirewallRule::new(
            id.to_string(),
            action,
            Direction::Inbound,
            Protocol::Tcp,
            "*".to_string(),
            "22".to_string(),
            "public".to_string(),
        )
        .unwrap()
    }

    #[test]
    fn test_rule_creation() {
        let r = rule("r1", RuleAction::Allow);
        assert_eq!(r.id, "r1");
        assert_eq!(r.action, RuleAction::Allow);
        assert!(r.enabled);
        assert_eq!(r.zone, "public");
    }

    #[test]
    fn test_rule_validation() {
        assert!(FirewallRule::new(
            "".to_string(),
            RuleAction::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            "*".to_string(),
            "22".to_string(),
            "public".to_string()
        )
        .is_err());
        assert!(FirewallRule::new(
            "r".to_string(),
            RuleAction::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            "*".to_string(),
            "22".to_string(),
            "".to_string()
        )
        .is_err());
    }

    #[test]
    fn test_add_and_get_rule() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();

        assert!(mgr.get_rule("r1").is_some());
        assert_eq!(mgr.list_rules(None).len(), 1);
    }

    #[test]
    fn test_duplicate_rule_rejected() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();
        assert!(mgr.add_rule(rule("r1", RuleAction::Deny)).is_err());
    }

    #[test]
    fn test_remove_rule() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();
        mgr.remove_rule("r1").unwrap();
        assert!(mgr.get_rule("r1").is_none());
        assert!(mgr.remove_rule("r1").is_err());
    }

    #[test]
    fn test_evaluate_match() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("ssh", RuleAction::Allow)).unwrap();
        mgr.set_default_policy("public", RuleAction::Deny);

        // Matching rule → Allow
        assert_eq!(
            mgr.evaluate("public", Direction::Inbound, Protocol::Tcp, "22", "1.2.3.4"),
            RuleAction::Allow
        );
        // Non-matching port → default Deny
        assert_eq!(
            mgr.evaluate("public", Direction::Inbound, Protocol::Tcp, "80", "1.2.3.4"),
            RuleAction::Deny
        );
    }

    #[test]
    fn test_evaluate_direction_filter() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("ssh", RuleAction::Allow)).unwrap();

        // Rule is Inbound; outbound should not match
        assert_eq!(
            mgr.evaluate(
                "public",
                Direction::Outbound,
                Protocol::Tcp,
                "22",
                "1.2.3.4"
            ),
            RuleAction::Deny
        );
    }

    #[test]
    fn test_disabled_rule_skipped() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();
        mgr.set_rule_enabled("r1", false).unwrap();

        assert_eq!(
            mgr.evaluate("public", Direction::Inbound, Protocol::Tcp, "22", "*"),
            RuleAction::Deny
        );
        assert_eq!(mgr.enabled_rule_count(), 0);
    }

    #[test]
    fn test_rule_priority_ordering() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();

        let mut high = rule("high", RuleAction::Allow);
        high.set_priority(10);
        let mut low = rule("low", RuleAction::Deny);
        low.set_priority(200);

        mgr.add_rule(low).unwrap();
        mgr.add_rule(high).unwrap();

        // High priority evaluated first
        assert_eq!(
            mgr.evaluate("public", Direction::Inbound, Protocol::Tcp, "22", "*"),
            RuleAction::Allow
        );
        assert_eq!(mgr.rule_order[0], "high");
    }

    #[test]
    fn test_zone_filtering() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();
        let mut r2 = rule("r2", RuleAction::Deny);
        r2.zone = "private".to_string();
        mgr.add_rule(r2).unwrap();

        assert_eq!(mgr.list_rules(Some("public")).len(), 1);
        assert_eq!(mgr.list_rules(Some("private")).len(), 1);
        assert_eq!(mgr.list_rules(None).len(), 2);
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path.clone()).unwrap();
        mgr.add_rule(rule("r1", RuleAction::Allow)).unwrap();
        mgr.set_default_policy("public", RuleAction::Allow);
        mgr.save().unwrap();

        let loaded = FirewallManager::new(path).unwrap();
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(
            loaded.default_policies.get("public"),
            Some(&RuleAction::Allow)
        );
    }

    #[test]
    fn test_unknown_zone_rejected() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        let mut r = rule("r1", RuleAction::Allow);
        r.zone = "nonexistent".to_string();
        assert!(mgr.add_rule(r).is_err());
    }

    #[test]
    fn test_add_zone() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("fw.json");
        let mut mgr = FirewallManager::new(path).unwrap();
        mgr.add_zone("dmz".to_string());
        assert!(mgr.list_zones().contains(&"dmz".to_string()));
    }
}
