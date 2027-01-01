use super::*;

const C1: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn permission_increases_require_consent_but_reductions_do_not() {
    let before = json!({"Context": {"shared": "network;", "filesystems": "home;"}, "Session Bus Policy": {"org.a": "own"}});
    let after = json!({"Context": {"shared": "network;", "filesystems": "home:ro;"}, "Session Bus Policy": {"org.a": "talk"}, "Application": {"name": "x"}});
    assert!(permission_additions(&before, &after).is_empty());

    let before = json!({"Context": {"shared": "network;", "filesystems": "home:ro;!host;"}});
    let after = json!({"Context": {"shared": "network;ipc;", "filesystems": "home;"}, "Environment": {"X": "1"}});
    let additions = permission_additions(&before, &after);
    let requested = additions
        .iter()
        .map(|a| {
            (
                a["key"].as_str().unwrap().to_owned(),
                a["requested"].clone(),
            )
        })
        .collect::<Vec<_>>();
    assert!(requested.contains(&("shared".into(), json!("ipc"))));
    assert!(requested.contains(&(
        "filesystems".into(),
        json!("home;Removed restriction !host")
    )));
    assert!(requested.contains(&("X".into(), json!("1"))));
}

#[test]
fn reinstall_targets_are_plain_ref_components() {
    let request = json!({"branch": "master", "arch": "x86_64"});
    assert_eq!(
        Target::from_request(&request).unwrap(),
        Target {
            branch: Some("master"),
            arch: Some("x86_64")
        }
    );
    assert_eq!(Target::from_request(&json!({})).unwrap(), Target::default());
    for bad in [
        json!({"branch": ""}),
        json!({"branch": "../x"}),
        json!({"branch": "a/b"}),
        json!({"arch": 1}),
        json!({"branch": null}),
        json!({"branch": "-x"}),
    ] {
        assert!(Target::from_request(&bad).is_err(), "{bad}");
    }
    let pinned = Target {
        branch: Some("master"),
        arch: None,
    };
    assert_eq!(
        perform(
            "org.example.App",
            "flathub",
            pinned,
            None,
            &Value::Null,
            None,
            "update"
        )
        .unwrap_err()
        .0,
        "updates keep the installed branch"
    );
    assert!(
        perform(
            "org.example.App",
            "flathub",
            Target {
                branch: Some("a/b"),
                arch: None
            },
            None,
            &Value::Null,
            None,
            "install"
        )
        .is_err()
    );
}

#[test]
fn confirmation_edits_may_only_restrict() {
    let grant = json!([{"category": "shared", "value": "network", "allow": true}]);
    for action in ["install", "update"] {
        let error = perform(
            "org.example.App",
            "flathub",
            Target::default(),
            Some(C1),
            &grant,
            None,
            action,
        )
        .unwrap_err();
        assert_eq!(error.0, "transaction consent may only add restrictions");
    }
}

#[test]
fn missing_download_reports_only_a_fixed_reason() {
    let mut failure = ffi::Failure {
        not_installed: false,
        reason: None,
        detail: "While fetching https://example.org/repo/object: Server returned HTTP 404".into(),
    };
    assert_eq!(transaction_reason(&failure), Some("download-not-found"));
    failure.detail = "While fetching https://example.org/404: Server returned HTTP 500".into();
    assert_eq!(transaction_reason(&failure), None);
}
