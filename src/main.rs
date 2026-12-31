// SPDX-License-Identifier: MIT
//! One bounded JSON request on stdin, one JSON response on stdout; policy is
//! never mutated implicitly. Refusals never echo the request, paths or stderr.
use enzimos_app_permissions::{
    MAX_OUTPUT, PolicyError, Result, access, backend, portals,
    transactions::{self, Target},
};
use serde_json::{Value, json};
use std::io::{Read, Write};

fn handle(request: &Value) -> Result<Value> {
    let invalid = || PolicyError("invalid request".into());
    if request["schema_version"] != 1 || !request["schema_version"].is_u64() {
        return Err(PolicyError("unsupported request schema".into()));
    }
    let method = request["method"].as_str().ok_or_else(invalid)?;
    let stream = match request.get("stream") {
        None => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err(invalid()),
    };
    if stream && method != "install.confirm" && method != "update.confirm" {
        return Err(PolicyError("invalid stream request".into()));
    }
    let event = if method == "update.confirm" {
        "update.progress"
    } else {
        "install.progress"
    };
    let mut emit = |mut progress: Value| {
        progress["schema_version"] = json!(1);
        progress["event"] = json!(event);
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{progress}");
        let _ = out.flush();
    };
    let sink: Option<&mut dyn FnMut(Value)> = if stream { Some(&mut emit) } else { None };
    let text = |key: &str| request[key].as_str().ok_or_else(invalid);
    match method {
        "inspect" => backend::inspect(
            &backend::run_flatpak,
            &backend::Subject::from_value(&request["subject"])?,
        ),
        "toggle" => backend::toggle(
            &backend::run_flatpak,
            &backend::Subject::from_value(&request["subject"])?,
            &request["review_token"],
            &request["change"],
        ),
        "apply" => {
            let subject = backend::Subject::from_value(&request["subject"])?;
            let reset = request.get("reset").cloned().unwrap_or(Value::Bool(false));
            if request.get("changes").is_none() || request.get("review_token").is_none() {
                return Err(invalid());
            }
            backend::apply(
                &backend::run_flatpak,
                &subject,
                &request["review_token"],
                &request["changes"],
                &reset,
            )
        }
        "access.compare" => access::compare(&request["apps"]),
        "portal.inspect" => portals::inspect(&portals::SessionStore::connect()?, text("app_id")?),
        "portal.change" => {
            if request.get("values").is_none() {
                return Err(invalid());
            }
            portals::change(
                &portals::SessionStore::connect()?,
                text("app_id")?,
                &request["review_token"],
                text("table")?,
                text("resource")?,
                &request["values"],
            )
        }
        "install.review" | "update.review" => transactions::perform_in(
            text("app_id")?,
            text("remote")?,
            Target::from_request(request)?,
            None,
            &Value::Null,
            None,
            if method == "install.review" {
                "install"
            } else {
                "update"
            },
            system_installation(request)?,
        ),
        "install.confirm" | "update.confirm" => {
            if request.get("changes").is_none() {
                return Err(invalid());
            }
            let action = if method == "install.confirm" {
                "install"
            } else {
                "update"
            };
            transactions::perform_in(
                text("app_id")?,
                text("remote")?,
                Target::from_request(request)?,
                Some(text("review_token")?),
                &request["changes"],
                sink,
                action,
                system_installation(request)?,
            )
        }
        _ => Err(PolicyError("unsupported operation".into())),
    }
}

/// Optional `"installation"`: absent or `"user"` (default), or `"system"` for updates of
/// system-wide apps.
fn system_installation(request: &Value) -> Result<bool> {
    match request.get("installation") {
        None => Ok(false),
        Some(Value::String(v)) if v == "user" => Ok(false),
        Some(Value::String(v)) if v == "system" => Ok(true),
        _ => Err(PolicyError("unsupported installation scope".into())),
    }
}

fn main() -> std::process::ExitCode {
    let mut raw = Vec::new();
    let result = std::io::stdin()
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| PolicyError("request unavailable".into()))
        .and_then(|_| {
            if raw.len() > MAX_OUTPUT {
                Err(PolicyError("request exceeds limit".into()))
            } else {
                Ok(())
            }
        })
        .and_then(|()| {
            serde_json::from_slice::<Value>(&raw).map_err(|_| PolicyError("invalid request".into()))
        })
        .and_then(|request| handle(&request));
    let mut out = std::io::stdout().lock();
    match result {
        Ok(value) => {
            let _ = writeln!(out, "{}", json!({"ok": true, "result": value}));
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("enzimos-app-permissions: refused: {}", error.0);
            let mut reply = json!({"ok": false, "error": "policy-request-unavailable"});
            if let Some(reason) = enzimos_app_permissions::public_reason(&error) {
                reply["reason"] = json!(reason);
            }
            let _ = writeln!(out, "{reply}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod installation_tests {
    use super::*;

    #[test]
    fn install_review_and_confirmation_refuse_non_user_scopes() {
        for method in ["install.review", "install.confirm"] {
            for (installation, refusal) in [
                (json!("system"), "system installation accepts updates only"),
                (json!("other"), "unsupported installation scope"),
                (json!(1), "unsupported installation scope"),
            ] {
                let request = json!({
                    "schema_version": 1,
                    "method": method,
                    "app_id": "org.example.App",
                    "remote": "fixture",
                    "installation": installation,
                    "changes": [],
                    "review_token": "fixture",
                });
                assert_eq!(handle(&request).unwrap_err().0, refusal, "{method}");
            }
        }
    }
}
