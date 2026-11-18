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
fn escaped_declarations_stay_opaque() {
    let additions = permission_additions(
        &json!({"Context": {"filesystems": "a\\;b;"}}),
        &json!({"Context": {"filesystems": "c;"}}),
    );
    assert_eq!(additions[0]["requested"], "c;");
}

#[test]
fn plans_are_sorted_bound_and_update_plans_list_additions() {
    let op = |r: &str| json!({"type": "update", "ref": r, "commit": C1, "metadata": {"Context": {"shared": "network;"}}, "previous_metadata": {}});
    let plan = resolved_plan(
        vec![op("app/b/x86_64/stable"), op("app/a/x86_64/stable")],
        json!({"name": "flathub"}),
        vec![],
        "update",
        Some(json!({"commit": C1})),
    )
    .unwrap();
    assert_eq!(plan["operations"][0]["ref"], "app/a/x86_64/stable");
    assert_eq!(plan["requires_consent"], true);
    assert_eq!(
        plan["permission_additions"][0]["ref"],
        "app/a/x86_64/stable"
    );
    assert!(hex64(plan["review_token"].as_str().unwrap()));
    assert!(
        resolved_plan(
            vec![op("app/a/x86_64/stable"); 2],
            json!({}),
            vec![],
            "update",
            Some(json!({"commit": C1}))
        )
        .is_err()
    );
    assert!(resolved_plan(vec![], json!({}), vec![], "install", None).is_err());
    assert!(resolved_plan(vec![], json!({}), vec![], "update", None).is_err());
    let empty = resolved_plan(
        vec![],
        json!({}),
        vec![],
        "update",
        Some(json!({"commit": C1})),
    )
    .unwrap();
    assert_eq!(empty["no_update"], true);
    // Completion must observe the reviewed ref in the installation actually mutated.
    let plan = json!({"operations":[{"ref":"app/org.example.App/x86_64/stable"}]});
    let run = |args: &[String], _: std::time::Instant| -> Result<String> {
        if args[0] == "info" {
            assert_eq!(args.last().unwrap(), "app/org.example.App/x86_64/stable");
            if args.iter().any(|a| a == "--show-commit") {
                return Ok(if args.iter().any(|a| a == "--system") {
                    C1.to_owned()
                } else {
                    "b".repeat(64)
                });
            }
            return Ok("[Context]\nshared=network;\n".into());
        }
        Ok(String::new())
    };
    let value = deployment_readback(
        &run,
        "org.example.App",
        true,
        plan.clone(),
        Some(json!(C1)),
        false,
        "update",
    );
    assert_eq!(value["status"], "updated");
    assert_eq!(value["snapshot"]["subject"]["scope"], "system");
    assert_eq!(
        deployment_readback(
            &run,
            "org.example.App",
            false,
            plan,
            Some(json!(C1)),
            false,
            "update"
        )["status"],
        "installed-commit-mismatch"
    );
}

#[test]
fn stalls_cancel_downloads_but_not_deployment() {
    let (s, m) = (Duration::from_secs, Duration::from_secs(300));
    let total = s(6 * 3600);
    assert!(!watchdog_expired(s(299), s(1000), m, total, false));
    assert!(watchdog_expired(s(300), s(1000), m, total, false));
    assert!(!watchdog_expired(s(3000), s(4000), m, total, true));
    assert!(watchdog_expired(s(0), total, m, total, true));
}

#[test]
fn review_failures_disclose_only_fixed_reasons() {
    // FLATPAK_ERROR_RUNTIME_NOT_FOUND: an app whose runtime no dependency source carries.
    let failure = ffi::Failure {
        not_installed: false,
        reason: ffi::classify(true, false, 8),
    };
    assert_eq!(
        review_failure(failure).0,
        crate::reason::RUNTIME_UNAVAILABLE
    );
    assert_eq!(
        ffi::classify(true, false, 7),
        Some(crate::reason::REMOTE_NOT_FOUND)
    );
    assert_eq!(
        ffi::classify(true, false, 21),
        Some(crate::reason::APP_NOT_FOUND)
    );
    assert_eq!(
        ffi::classify(false, true, 19),
        Some(crate::reason::TIMED_OUT)
    );
    assert_eq!(
        ffi::classify(false, false, 8),
        None,
        "another domain's code means nothing"
    );
    assert_eq!(
        ffi::classify(true, false, 4),
        None,
        "an abort is not a public reason"
    );
    let unknown = review_failure(ffi::Failure {
        not_installed: false,
        reason: None,
    });
    assert_eq!(
        crate::public_reason(&unknown),
        Some(crate::reason::REVIEW_INCOMPLETE)
    );
    assert_eq!(
        crate::public_reason(&ffi::unavailable(ffi::Failure {
            not_installed: false,
            reason: None
        })),
        None
    );
    assert_eq!(
        crate::public_reason(&PolicyError("/home/user/secret: no such file".into())),
        None
    );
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
