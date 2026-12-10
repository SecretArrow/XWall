//! Profile persistence: user apps + rules + enabled-state overrides,
//! stored as a single JSON document (successor of simplewall's XML).

use crate::apps::{AppDb, AppEntry, AppKind};
use crate::rules::{Rule, RuleAction, RuleKind};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// On-disk profile document.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Profile {
    pub schema: u32,
    pub saved_at: i64,
    pub apps: Vec<AppSnapshot>,
    pub rules: Vec<RuleSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSnapshot {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: AppKind,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub silent: bool,
    #[serde(default)]
    pub undeletable: bool,
    #[serde(default)]
    pub timer_until: Option<i64>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSnapshot {
    pub name: String,
    #[serde(default)]
    pub rule_remote: String,
    #[serde(default)]
    pub rule_local: String,
    #[serde(default)]
    pub direction: crate::rules::Direction,
    #[serde(default)]
    pub address_family: crate::rules::AddressFamily,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default)]
    pub weight: Option<u8>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub kind: RuleKind,
    #[serde(default)]
    pub readonly: bool,
}

impl Profile {
    pub const SCHEMA: u32 = 1;

    /// Build a profile from the current databases.
    pub fn from_state(apps: &AppDb, rules: &[Rule]) -> Self {
        Self {
            schema: Self::SCHEMA,
            saved_at: chrono::Utc::now().timestamp(),
            apps: apps
                .iter()
                // Persist only user decisions (allowed/blocked/commented) so
                // the profile does not grow with every transient process.
                .filter(|a| {
                    a.enabled
                        || a.silent
                        || a.undeletable
                        || a.timer_until.is_some()
                        || !a.comment.is_empty()
                })
                .map(|a| AppSnapshot {
                    id: a.id.clone(),
                    name: a.name.clone(),
                    kind: a.kind,
                    enabled: a.enabled,
                    silent: a.silent,
                    undeletable: a.undeletable,
                    timer_until: a.timer_until,
                    comment: a.comment.clone(),
                })
                .collect(),
            rules: rules
                .iter()
                .filter(|r| r.kind == RuleKind::User)
                .map(|r| RuleSnapshot {
                    name: r.name.clone(),
                    rule_remote: r.rule_remote.clone(),
                    rule_local: r.rule_local.clone(),
                    direction: r.direction,
                    address_family: r.address_family,
                    protocol: r.protocol,
                    action: r.action,
                    weight: r.weight,
                    apps: r.apps.clone(),
                    enabled: r.enabled,
                    kind: r.kind,
                    readonly: r.readonly,
                })
                .collect(),
        }
    }

    /// Merge a loaded profile into fresh databases (the caller re-scans the
    /// machine for the current app list, then overlays saved state).
    pub fn merge_into(&self, apps: &mut AppDb, rules: &mut Vec<Rule>) {
        for snap in &self.apps {
            // Re-create the entry if the scan did not find it (keeps user
            // custom entries alive like simplewall's keep-unused-apps).
            if apps.get(&snap.id).is_none() {
                let mut e = AppEntry::new(snap.id.clone(), snap.name.clone(), snap.kind);
                e.enabled = snap.enabled;
                e.silent = snap.silent;
                e.undeletable = snap.undeletable;
                e.timer_until = snap.timer_until;
                e.comment = snap.comment.clone();
                apps.upsert(e);
            } else if let Some(e) = apps.get_mut(&snap.id) {
                e.enabled = snap.enabled;
                e.silent = snap.silent;
                e.timer_until = snap.timer_until;
                e.comment.clone_from(&snap.comment);
            }
        }
        for snap in &self.rules {
            // Dedupe against rules of ANY kind by name: a saved user rule
            // that collides with a builtin (System/Blocklist) name would
            // create a duplicate entry sharing the same WFP owner key —
            // touching one silently deletes the other's filters.
            if rules.iter().any(|r| r.name == snap.name) {
                // Same-name user rule: replace in place (saved decision
                // wins over the stale in-memory copy).
                if let Some(existing) = rules.iter_mut().find(|r| r.name == snap.name) {
                    if existing.kind == RuleKind::User {
                        existing.rule_remote = snap.rule_remote.clone();
                        existing.rule_local = snap.rule_local.clone();
                        existing.direction = snap.direction;
                        existing.address_family = snap.address_family;
                        existing.protocol = snap.protocol;
                        existing.action = snap.action;
                        existing.weight = snap.weight;
                        existing.apps = snap.apps.clone();
                        existing.enabled = snap.enabled;
                        existing.readonly = snap.readonly;
                    }
                }
                continue;
            }
            let (_, parse_err) = crate::rules::parse_rule_string(&snap.rule_remote);
            let r = Rule {
                name: snap.name.clone(),
                rule_remote: snap.rule_remote.clone(),
                rule_local: snap.rule_local.clone(),
                direction: snap.direction,
                address_family: snap.address_family,
                protocol: snap.protocol,
                action: snap.action,
                weight: snap.weight,
                apps: snap.apps.clone(),
                enabled: snap.enabled,
                kind: snap.kind,
                // Recompute on load: a rule saved with a bad string must
                // keep showing its parse error after restart.
                parse_error: parse_err,
                readonly: snap.readonly,
            };
            rules.push(r);
        }
    }

    /// Atomic save: write to a sibling temp file, then rename over the
    /// target. A crash mid-write leaves the previous profile intact
    /// instead of a truncated file (which silently lost every user
    /// decision on the next boot).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let p: Profile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Direction;

    fn tmp_file(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("xwall-test-{}-{}", name, std::process::id()));
        p
    }

    #[test]
    fn profile_roundtrip_and_merge() {
        let mut apps = AppDb::new();
        let mut a = AppEntry::new("c:\\x\\a.exe".into(), "a.exe".into(), AppKind::Regular);
        a.enabled = true;
        apps.upsert(a);

        let rules = vec![{
            let mut r = Rule::new("Allow DNS");
            r.rule_remote = "8.8.8.8:53".into();
            r.direction = Direction::Outbound;
            r
        }];

        let p = Profile::from_state(&apps, &rules);
        let file = tmp_file("profile.json");
        p.save(&file).unwrap();
        let loaded = Profile::load(&file).unwrap();
        assert_eq!(loaded.apps.len(), 1);
        assert_eq!(loaded.rules.len(), 1);
        assert!(loaded.apps[0].enabled);
        assert_eq!(loaded.rules[0].rule_remote, "8.8.8.8:53");
        let _ = std::fs::remove_file(&file);

        // Merge into fresh state: apps restored, user rule restored.
        let mut fresh_apps = AppDb::new();
        let mut fresh_rules: Vec<Rule> = Vec::new();
        loaded.merge_into(&mut fresh_apps, &mut fresh_rules);
        assert_eq!(fresh_apps.len(), 1);
        assert_eq!(fresh_rules.len(), 1);
        assert_eq!(fresh_rules[0].kind, RuleKind::User);
    }

    #[test]
    fn merge_does_not_duplicate_user_rules() {
        let mut rules: Vec<Rule> = vec![Rule::new("R")];
        let p = Profile {
            schema: 1,
            saved_at: 0,
            apps: vec![],
            rules: vec![RuleSnapshot {
                name: "R".into(),
                rule_remote: String::new(),
                rule_local: String::new(),
                direction: Direction::Any,
                address_family: crate::rules::AddressFamily::Any,
                protocol: 0,
                action: RuleAction::Allow,
                weight: None,
                apps: vec![],
                enabled: true,
                kind: RuleKind::User,
                readonly: false,
            }],
        };
        let mut apps = AppDb::new();
        p.merge_into(&mut apps, &mut rules);
        // The existing rule with the same name is kept, not duplicated.
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn merge_does_not_duplicate_user_rules_strict() {
        // Existing user rule with same name: not replaced, not duplicated.
        let mut rules: Vec<Rule> = vec![Rule::new("R")];
        rules[0].kind = RuleKind::User;
        let snap = RuleSnapshot {
            name: "R".into(),
            rule_remote: "1.1.1.1".into(),
            rule_local: String::new(),
            direction: crate::rules::Direction::Any,
            address_family: crate::rules::AddressFamily::Any,
            protocol: 0,
            action: RuleAction::Allow,
            weight: None,
            apps: vec![],
            enabled: true,
            kind: RuleKind::User,
            readonly: false,
        };
        let p = Profile {
            schema: 1,
            saved_at: 0,
            apps: vec![],
            rules: vec![snap],
        };
        let mut apps = AppDb::new();
        p.merge_into(&mut apps, &mut rules);
        assert_eq!(rules.len(), 1);
        // Saved user decisions win over the stale in-memory copy: the
        // profile is the durable record of what the user chose.
        assert_eq!(rules[0].rule_remote, "1.1.1.1");
    }
}
