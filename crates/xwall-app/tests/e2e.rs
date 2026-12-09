//! End-to-end service lifecycle test (runs with the engine simulator on
//! Linux CI; exercises the same code paths the Tauri commands call).

use xwall_app::service::AppService;
use xwall_core::apps::{AppDb, AppEntry, AppKind};
use xwall_core::net::Proto;
use xwall_core::rules::{parse_rule_string, rule_matches, RuleAction, RuleKind};

#[test]
fn e2e_full_flow() {
    // 1. Bootstrap the service (builtin rules load from the embedded json).
    let svc = std::sync::Arc::new(AppService::new());
    svc.bootstrap().expect("bootstrap");

    // 2. Rules are present and parseable.
    let rules = svc.rules.lock().unwrap().clone();
    assert!(!rules.is_empty());
    assert!(rules.iter().all(|r| r.parse_error.is_none()));

    // 3. Enable filtering → provider installed.
    let state = svc.set_filtering(true).expect("install");
    assert_eq!(state, "enabled");

    // 4. Register an app, allow it → filter installed for it.
    {
        let mut apps = svc.apps.lock().unwrap();
        let a = AppEntry::new(
            "c:\\e2e\\app.exe".into(),
            "app.exe".into(),
            AppKind::Regular,
        );
        apps.upsert(a);
    }
    svc.set_app_enabled("c:\\e2e\\app.exe", true)
        .expect("allow app");
    assert!(svc.engine.filter_count() >= 1);

    // 5. Monitoring tick produces a coherent snapshot.
    let snap = svc.tick().expect("tick");
    assert_eq!(snap.install_state, "enabled");
    assert!(snap.apps.iter().any(|a| a.id == "c:\\e2e\\app.exe"));

    // 6. Quick-block removes the app's filters and marks it silent.
    svc.quick_block("c:\\e2e\\app.exe").expect("quick block");
    let blocked = svc
        .apps
        .lock()
        .unwrap()
        .get("c:\\e2e\\app.exe")
        .cloned()
        .unwrap();
    assert!(!blocked.enabled);
    assert!(blocked.silent);

    // 7. Rule matching sanity with the builtin DNS rule shape.
    let (parts, err) = parse_rule_string("53");
    assert!(err.is_none());
    assert!(rule_matches(
        &parts,
        Some(&"10.1.2.3".parse().unwrap()),
        Some(53)
    ));

    // 8. Disable filtering → all filters removed.
    let state = svc.set_filtering(false).expect("uninstall");
    assert_eq!(state, "disabled");
    assert_eq!(svc.engine.filter_count(), 0);
}

#[test]
fn e2e_profile_roundtrip() {
    // Each test gets its own profile dir; no process-global env needed.
    let dir = std::env::temp_dir().join(format!(
        "xwall-e2e-profile-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let svc = AppService::new_with_profile_dir(Some(dir.clone()));
    svc.bootstrap().unwrap();
    {
        let mut apps = svc.apps.lock().unwrap();
        let mut a = AppEntry::new("c:\\x.exe".into(), "x.exe".into(), AppKind::Regular);
        a.enabled = true;
        apps.upsert(a);
    }
    svc.save_profile();
    // New service instance sees the persisted state.
    let svc2 = AppService::new_with_profile_dir(Some(dir.clone()));
    svc2.bootstrap().unwrap();
    let got = svc2.apps.lock().unwrap().get("c:\\x.exe").cloned();
    assert!(got.is_some_and(|a| a.enabled));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e2e_apps_db_queries() {
    let mut db = AppDb::new();
    let mut a = AppEntry::new("a.exe".into(), "a.exe".into(), AppKind::Regular);
    a.stats.cpu_percent = 30.0;
    a.stats.memory_bytes = 1000;
    let mut b = AppEntry::new("b.exe".into(), "b.exe".into(), AppKind::Regular);
    b.net.rate_in = 99.0;
    db.upsert(a);
    db.upsert(b);
    assert_eq!(db.top_by_cpu(1)[0].id, "a.exe");
    assert_eq!(db.top_by_bandwidth(1)[0].id, "b.exe");
    assert_eq!(db.top_by_memory(1)[0].id, "a.exe");
    // Protocol numbers still line up for the UI serialization.
    assert_eq!(Proto::Tcp.number(), 6);
    assert_eq!(Proto::Udp.number(), 17);
    // Rule weight ladder (mirrors simplewall's FWW_* constants).
    let mut r = xwall_core::rules::Rule::new("t");
    r.kind = RuleKind::Blocklist;
    assert_eq!(r.effective_weight(), 0x0D);
    r.action = RuleAction::Block;
    r.kind = RuleKind::User;
    assert_eq!(r.effective_weight(), 0x0C);
}
