//! Built-in rules shipped with XWall: system rules + blocklists.
//!
//! Successor of simplewall's `profile_internal.xml`. We ship JSON so the
//! rules are data, loadable and testable on any platform.

use crate::rules::{parse_rule_string, Rule, RuleAction, RuleKind};
use serde::{Deserialize, Serialize};

/// A built-in rule as stored in `rules_builtin.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinRule {
    pub name: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub readonly: bool,
}

fn default_action() -> String {
    "allow".into()
}

/// The three blocklist groups with enabled-state numbers (0 disable,
/// 1 allow, 2 block) like simplewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistState {
    #[default]
    Disabled,
    Allow,
    Block,
}

impl BlocklistState {
    pub fn from_num(n: u8) -> Self {
        match n {
            1 => BlocklistState::Allow,
            2 => BlocklistState::Block,
            _ => BlocklistState::Disabled,
        }
    }

    pub fn as_num(self) -> u8 {
        match self {
            BlocklistState::Disabled => 0,
            BlocklistState::Allow => 1,
            BlocklistState::Block => 2,
        }
    }
}

/// Convert a builtin rule into a domain [`Rule`].
pub fn builtin_to_rule(br: &BuiltinRule) -> Rule {
    let mut r = Rule::new(&br.name);
    r.rule_remote = br.rule.clone();
    r.direction = match br.direction.as_str() {
        "outbound" => crate::rules::Direction::Outbound,
        "inbound" => crate::rules::Direction::Inbound,
        _ => crate::rules::Direction::Any,
    };
    r.protocol = br.protocol;
    r.action = if br.action.eq_ignore_ascii_case("block") {
        RuleAction::Block
    } else {
        RuleAction::Allow
    };
    r.apps = br.apps.clone();
    r.kind = if br.group == "system" {
        RuleKind::System
    } else {
        RuleKind::Blocklist
    };
    r.enabled = br.enabled;
    r.readonly = br.readonly || br.group == "system";
    r
}

/// Parse a builtin rules JSON document into domain rules, reporting any
/// rule string that fails to parse (kept with `parse_error` set).
pub fn load_builtin_rules(json: &str) -> Result<Vec<Rule>, String> {
    let docs: Vec<BuiltinRule> = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(docs.len());
    for br in docs {
        let mut r = builtin_to_rule(&br);
        let (_, err) = parse_rule_string(&r.rule_remote);
        r.parse_error = err;
        out.push(r);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
      {"name":"Allow DNS (out)","rule":"53","direction":"outbound","protocol":17,"action":"allow","apps":["svchost.exe"],"group":"system","enabled":true,"readonly":true},
      {"name":"Block telemetry","rule":"93.184.216.34;93.184.216.0/24","direction":"outbound","protocol":0,"action":"block","apps":[],"group":"spy","enabled":false,"readonly":false}
    ]"#;

    #[test]
    fn parses_builtin_document() {
        let rules = load_builtin_rules(SAMPLE).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].kind, RuleKind::System);
        assert!(rules[0].readonly);
        assert_eq!(rules[0].protocol, 17);
        assert_eq!(rules[0].parse_error, None);
        assert_eq!(rules[1].kind, RuleKind::Blocklist);
        assert_eq!(rules[1].action, RuleAction::Block);
        assert!(!rules[1].enabled);
    }

    #[test]
    fn bad_rule_string_is_flagged_not_fatal() {
        let json = r#"[{"name":"Bad","rule":"999.999.1.1","action":"allow","group":"spy","enabled":true}]"#;
        let rules = load_builtin_rules(json).unwrap();
        assert!(rules[0].parse_error.is_some());
    }

    #[test]
    fn blocklist_states() {
        assert_eq!(BlocklistState::from_num(0), BlocklistState::Disabled);
        assert_eq!(BlocklistState::from_num(1), BlocklistState::Allow);
        assert_eq!(BlocklistState::from_num(2), BlocklistState::Block);
        assert_eq!(BlocklistState::Block.as_num(), 2);
    }
}
