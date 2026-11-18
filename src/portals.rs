// SPDX-License-Identifier: MIT
//! Remembered portal grants via the documented per-user PermissionStore API.
//! Only this application's entries are ever returned or changed.
use crate::{MAX_OUTPUT, PolicyError, Result, app_identity, digest, refused};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const BUS: &str = "org.freedesktop.impl.portal.PermissionStore";
const PATH: &str = "/org/freedesktop/impl/portal/PermissionStore";
/// No document grants: they would expose unrelated apps' file metadata.
const TABLES: [&str; 9] = [
    "devices",
    "location",
    "notifications",
    "background",
    "desktop-used-apps",
    "inhibit",
    "access",
    "screenshot",
    "screencast",
];

fn yes_no(table: &str, resource: &str) -> bool {
    matches!(
        (table, resource),
        ("devices", "camera" | "microphone" | "speakers")
            | ("notifications", "notification")
            | ("background", "background")
    )
}

pub type Permissions = HashMap<String, Vec<String>>;

pub trait Store {
    /// `None` when the table does not exist.
    fn list(&self, table: &str, deadline: Instant) -> Result<Option<Vec<String>>>;
    fn lookup(&self, table: &str, resource: &str, deadline: Instant) -> Result<Permissions>;
    fn delete(&self, table: &str, resource: &str, app_id: &str, deadline: Instant) -> Result<()>;
    fn set(
        &self,
        table: &str,
        resource: &str,
        app_id: &str,
        values: &[String],
        deadline: Instant,
    ) -> Result<()>;
}

pub struct SessionStore {
    runtime: tokio::runtime::Runtime,
    proxy: zbus::Proxy<'static>,
}

impl SessionStore {
    pub fn connect() -> Result<Self> {
        let unavailable = || PolicyError("portal store unavailable".into());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| unavailable())?;
        let proxy = runtime.block_on(async {
            let connection = zbus::Connection::session()
                .await
                .map_err(|_| unavailable())?;
            zbus::Proxy::new_owned(connection, BUS, PATH, BUS)
                .await
                .map_err(|_| unavailable())
        })?;
        Ok(Self { runtime, proxy })
    }

    fn call<
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
    >(
        &self,
        method: &str,
        body: &B,
        deadline: Instant,
    ) -> Result<Option<R>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return refused("portal deadline exceeded");
        }
        self.runtime.block_on(async {
            match tokio::time::timeout(remaining, self.proxy.call_method(method, body)).await {
                Err(_) => refused("portal deadline exceeded"),
                Ok(Ok(reply)) => {
                    if reply.data().len() > MAX_OUTPUT {
                        return refused("portal response exceeds limit");
                    }
                    reply
                        .body()
                        .deserialize::<R>()
                        .map(Some)
                        .map_err(|_| PolicyError("portal store unavailable".into()))
                }
                Ok(Err(zbus::Error::MethodError(name, _, _)))
                    if name.as_str() == "org.freedesktop.portal.Error.NotFound" =>
                {
                    Ok(None)
                }
                Ok(Err(_)) => refused("portal store unavailable"),
            }
        })
    }
}

impl Store for SessionStore {
    fn list(&self, table: &str, deadline: Instant) -> Result<Option<Vec<String>>> {
        self.call::<_, Vec<String>>("List", &(table,), deadline)
    }
    fn lookup(&self, table: &str, resource: &str, deadline: Instant) -> Result<Permissions> {
        let reply = self.call::<_, (Permissions, zbus::zvariant::OwnedValue)>(
            "Lookup",
            &(table, resource),
            deadline,
        )?;
        reply
            .map(|r| r.0)
            .ok_or_else(|| PolicyError("portal resource absent".into()))
    }
    fn delete(&self, table: &str, resource: &str, app_id: &str, deadline: Instant) -> Result<()> {
        self.call::<_, ()>("DeletePermission", &(table, resource, app_id), deadline)?
            .ok_or_else(|| PolicyError("portal resource absent".into()))
    }
    fn set(
        &self,
        table: &str,
        resource: &str,
        app_id: &str,
        values: &[String],
        deadline: Instant,
    ) -> Result<()> {
        self.call::<_, ()>(
            "SetPermission",
            &(table, false, resource, app_id, values),
            deadline,
        )?
        .ok_or_else(|| PolicyError("portal resource absent".into()))
    }
}

pub fn inspect(store: &dyn Store, app_id: &str) -> Result<Value> {
    app_identity(app_id)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut grants = Vec::new();
    let mut tables = Vec::new();
    for table in TABLES {
        let Some(mut ids) = store.list(table, deadline)? else {
            tables.push(json!({"table": table, "status": "absent"}));
            continue;
        };
        // One oversized table stays unreadable without hiding the others.
        if ids.len() > 128 || ids.iter().any(|i| i.len() > 4096) {
            tables.push(json!({"table": table, "status": "too-large"}));
            continue;
        }
        tables.push(json!({"table": table, "status": "available"}));
        ids.sort();
        for resource in ids {
            // Other applications' permissions are never returned.
            if let Some(values) = store.lookup(table, &resource, deadline)?.remove(app_id) {
                grants.push(json!({"table": table, "resource": resource, "values": values}));
            }
        }
        if json!(grants).to_string().len() > MAX_OUTPUT {
            return refused("portal grants exceed limit");
        }
    }
    let mut result = json!({"schema_version": 1, "app_id": app_id, "grants": grants, "tables": tables,
        "limitations": ["Portal-specific grants do not revoke broad static sandbox access."]});
    result["review_token"] = json!(digest(&result));
    Ok(result)
}

/// Change or delete one existing, reviewed grant of this application.
pub fn change(
    store: &dyn Store,
    app_id: &str,
    review_token: &Value,
    table: &str,
    resource: &str,
    values: &Value,
) -> Result<Value> {
    app_identity(app_id)?;
    let before = inspect(store, app_id)?;
    if review_token.as_str() != before["review_token"].as_str() {
        return refused("portal policy changed; review again");
    }
    if !before["grants"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["table"] == table && g["resource"] == resource)
    {
        return refused("only an existing grant can be edited");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    match values {
        Value::Null => store.delete(table, resource, app_id, deadline)?,
        value => {
            // Known yes/no resources only; location accuracy and other formats stay read-only.
            let answer = [json!(["yes"]), json!(["no"])]
                .into_iter()
                .find(|v| v == value)
                .ok_or_else(|| PolicyError("unsupported portal permission value".into()))?;
            if !yes_no(table, resource) {
                return refused("unsupported portal permission value");
            }
            store.set(
                table,
                resource,
                app_id,
                &[answer[0].as_str().unwrap().to_owned()],
                deadline,
            )?;
        }
    }
    Ok(match inspect(store, app_id) {
        Ok(snapshot) => json!({"status": "applied", "snapshot": snapshot}),
        Err(_) => json!({"status": "applied-readback-unavailable"}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake(RefCell<HashMap<(String, String), Permissions>>);
    impl Store for Fake {
        fn list(&self, table: &str, _: Instant) -> Result<Option<Vec<String>>> {
            if table == "location" {
                return Ok(None);
            }
            Ok(Some(
                self.0
                    .borrow()
                    .keys()
                    .filter(|(t, _)| t == table)
                    .map(|(_, r)| r.clone())
                    .collect(),
            ))
        }
        fn lookup(&self, table: &str, resource: &str, _: Instant) -> Result<Permissions> {
            Ok(self.0.borrow()[&(table.to_owned(), resource.to_owned())].clone())
        }
        fn delete(&self, table: &str, resource: &str, app: &str, _: Instant) -> Result<()> {
            self.0
                .borrow_mut()
                .get_mut(&(table.to_owned(), resource.to_owned()))
                .unwrap()
                .remove(app);
            Ok(())
        }
        fn set(
            &self,
            table: &str,
            resource: &str,
            app: &str,
            values: &[String],
            _: Instant,
        ) -> Result<()> {
            self.0
                .borrow_mut()
                .get_mut(&(table.to_owned(), resource.to_owned()))
                .unwrap()
                .insert(app.into(), values.to_vec());
            Ok(())
        }
    }
    fn store() -> Fake {
        let mut map = HashMap::new();
        for i in 0..129 {
            map.insert(
                ("screenshot".into(), format!("r{i}")),
                [("org.example.App".to_owned(), vec!["yes".to_owned()])].into(),
            );
        }
        map.insert(
            ("devices".into(), "camera".into()),
            [
                ("org.example.App".to_owned(), vec!["yes".to_owned()]),
                ("org.other.App".to_owned(), vec!["no".to_owned()]),
            ]
            .into(),
        );
        map.insert(
            ("devices".into(), "microphone".into()),
            [("org.other.App".to_owned(), vec!["yes".to_owned()])].into(),
        );
        Fake(RefCell::new(map))
    }

    #[test]
    fn only_this_apps_grants_are_returned() {
        let result = inspect(&store(), "org.example.App").unwrap();
        assert_eq!(
            result["grants"],
            json!([{"table": "devices", "resource": "camera", "values": ["yes"]}])
        );
        assert!(
            result["tables"]
                .as_array()
                .unwrap()
                .contains(&json!({"table": "location", "status": "absent"}))
        );
        assert!(
            result["tables"]
                .as_array()
                .unwrap()
                .contains(&json!({"table": "screenshot", "status": "too-large"}))
        );
    }

    #[test]
    fn reviewed_yes_no_change_and_delete_only_this_app() {
        let s = store();
        let token = inspect(&s, "org.example.App").unwrap()["review_token"].clone();
        let result = change(
            &s,
            "org.example.App",
            &token,
            "devices",
            "camera",
            &json!(["no"]),
        )
        .unwrap();
        assert_eq!(result["snapshot"]["grants"][0]["values"], json!(["no"]));
        assert!(
            change(
                &s,
                "org.example.App",
                &token,
                "devices",
                "camera",
                &Value::Null
            )
            .is_err(),
            "stale token"
        );
        let token = result["snapshot"]["review_token"].clone();
        change(
            &s,
            "org.example.App",
            &token,
            "devices",
            "camera",
            &Value::Null,
        )
        .unwrap();
        assert_eq!(s.0.borrow()[&("devices".into(), "camera".into())].len(), 1);
    }

    #[test]
    fn unknown_grants_and_values_refused() {
        let s = store();
        let token = inspect(&s, "org.example.App").unwrap()["review_token"].clone();
        assert!(
            change(
                &s,
                "org.example.App",
                &token,
                "devices",
                "microphone",
                &json!(["yes"])
            )
            .is_err()
        );
        assert!(
            change(
                &s,
                "org.example.App",
                &token,
                "devices",
                "camera",
                &json!(["maybe"])
            )
            .is_err()
        );
    }
}
