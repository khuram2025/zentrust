//! The OpenAPI description (docs/api/openapi.yaml) lists exactly the admin
//! API's routes and methods, so it cannot drift from the code.

use std::collections::BTreeSet;

const SOURCES: &[(&str, &str)] = &[
    ("admin_api", include_str!("../src/admin_api.rs")),
    ("admin_zt", include_str!("../src/admin_zt.rs")),
    ("installer", include_str!("../src/installer.rs")),
    ("networks", include_str!("../src/networks.rs")),
    ("oidc", include_str!("../src/oidc.rs")),
    ("webauthn", include_str!("../src/webauthn.rs")),
    ("updates", include_str!("../src/updates.rs")),
    ("lock", include_str!("../src/lock.rs")),
    ("tokens", include_str!("../src/tokens.rs")),
    ("changes", include_str!("../src/changes.rs")),
    ("ldap", include_str!("../src/ldap.rs")),
    ("saml", include_str!("../src/saml.rs")),
    ("routing", include_str!("../src/routing.rs")),
    ("verification", include_str!("../src/verification.rs")),
    ("route_auto", include_str!("../src/route_auto.rs")),
    ("route_path", include_str!("../src/route_path.rs")),
    ("health_api", include_str!("../src/health_api.rs")),
    ("paths", include_str!("../src/paths.rs")),
    ("path_history", include_str!("../src/path_history.rs")),
    ("path_tests", include_str!("../src/path_tests.rs")),
    ("direct", include_str!("../src/direct.rs")),
    ("lifecycle", include_str!("../src/lifecycle.rs")),
    ("notices", include_str!("../src/notices.rs")),
    (
        "overview_history",
        include_str!("../src/overview_history.rs"),
    ),
    ("events", include_str!("../src/events.rs")),
    ("firewall_api", include_str!("../src/firewall_api.rs")),
    ("local_access", include_str!("../src/local_access.rs")),
    ("objects", include_str!("../src/objects.rs")),
    ("rule_sets", include_str!("../src/rule_sets.rs")),
    ("access_tests", include_str!("../src/access_tests.rs")),
];

const METHODS: &[&str] = &["get", "post", "put", "patch", "delete"];

/// (method, path) pairs from the `.route(...)` calls of the admin routers.
fn from_code() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (module, src) in SOURCES {
        // the device API's routes (updates::device_routes) are not admin API
        let src = match src.find("pub fn device_routes") {
            Some(i) => {
                let end = src[i..].find("\n}\n").map_or(src.len(), |e| i + e);
                format!("{}{}", &src[..i], &src[end..])
            }
            None => src.to_string(),
        };
        let mut rest = src.as_str();
        while let Some(i) = rest.find(".route(") {
            rest = &rest[i + 7..];
            let q1 = rest.find('"').unwrap();
            let q2 = q1 + 1 + rest[q1 + 1..].find('"').unwrap();
            let path = &rest[q1 + 1..q2];
            let end = [".route(", ".merge(", ".layer(", ".with_state(", "\n}"]
                .iter()
                .filter_map(|m| rest[q2..].find(m))
                .min()
                .unwrap();
            let methods = &rest[q2..q2 + end];
            let mut found = false;
            for m in METHODS {
                let ident = |pos: usize| {
                    pos == 0 || {
                        let c = methods.as_bytes()[pos - 1];
                        !(c.is_ascii_alphanumeric() || c == b'_')
                    }
                };
                let pat = format!("{m}(");
                if methods.match_indices(&pat).any(|(p, _)| ident(p)) {
                    out.insert((m.to_string(), format!("/api{path}")));
                    found = true;
                }
            }
            assert!(found, "{module}: no method found for {path}");
        }
    }
    out
}

/// (method, path) pairs from the OpenAPI document.
fn from_spec() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut in_paths = false;
    let mut path = None;
    for line in zt_controller::admin_api::OPENAPI.lines() {
        if line == "paths:" {
            in_paths = true;
            continue;
        }
        if in_paths && !line.starts_with(' ') && !line.is_empty() {
            break;
        }
        if let Some(p) = line.strip_prefix("  /").and_then(|l| l.strip_suffix(':')) {
            path = Some(format!("/{p}"));
        } else if let Some(m) = line.strip_prefix("    ").and_then(|l| l.strip_suffix(':'))
            && METHODS.contains(&m)
        {
            out.insert((m.to_string(), path.clone().unwrap()));
        }
    }
    out
}

#[test]
fn openapi_lists_every_admin_route() {
    let code = from_code();
    let spec = from_spec();
    assert!(
        code.len() > 60,
        "found only {} routes in the code",
        code.len()
    );
    let missing: Vec<_> = code.difference(&spec).collect();
    let extra: Vec<_> = spec.difference(&code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "not in docs/api/openapi.yaml: {missing:?}\nin the spec but not the code: {extra:?}"
    );
}

#[test]
fn every_operation_names_its_permission() {
    let spec = zt_controller::admin_api::OPENAPI;
    let ops = from_spec().len();
    let perms = spec.matches("x-zentrust-permission:").count();
    assert_eq!(ops, perms, "each operation needs x-zentrust-permission");
}
