//! Which way traffic from one device to one address goes, and why: over the
//! mesh to another device, through a gateway, or outside ZenTrust.
//!
//! The answer comes from the compiled view, as clients get it, so it cannot
//! disagree with what they do. Whether one port is allowed, and every rule
//! that has a say, is `POST /firewall/explain`; this says where the traffic
//! goes.

use crate::{
    App,
    admin_api::{Perm, Session},
    error::{ApiError, ApiResult},
    firewall::Compiled,
    routing::{Ctx, explain, load},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use uuid::Uuid;
use zt_policy::{Action, Ipv4Net, PeerAccess, Selector};

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/devices/{id}/path-to", get(path_to))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct To {
    address: Ipv4Addr,
}

async fn path_to(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Query(to): Query<To>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let l = load(&app).await?;
    let mut v =
        find(&l.cx(), id, to.address, app.cfg.overlay_net).ok_or_else(ApiError::not_found)?;
    // a device that sits on the network itself reaches it directly
    if v["kind"] == "gateway"
        && let Some(route) = v["route"].as_str().and_then(|r| r.parse::<Ipv4Net>().ok())
        && route.prefix_len() > 0
        && app.hub.is_on(id, route).await
    {
        v["notes"] = json!([format!(
            "This device has an address in {route} itself, so its own network may carry the traffic instead."
        )]);
    }
    Ok(Json(v))
}

/// The ports `access` opens towards `ip`.
fn ports(access: &PeerAccess, ip: Ipv4Addr) -> Vec<String> {
    let all: BTreeSet<String> = access
        .outbound
        .iter()
        .filter(|g| g.net.covers(ip))
        .flat_map(|g| g.ports.iter().map(|p| p.to_string()))
        .collect();
    if all.contains("any") {
        vec!["any".into()]
    } else {
        all.into_iter().collect()
    }
}

fn find(cx: &Ctx, device: Uuid, ip: Ipv4Addr, overlay: Ipv4Net) -> Option<Value> {
    let me = cx.policy_device(device)?;
    let views = crate::fabric::views(cx.snap, cx.inputs);
    let c = Compiled::new(cx.snap, &cx.inputs.rules, &cx.inputs.devices, &views);
    let view = views.get(&device);
    let name = cx.device_name(device);
    let answer = |kind: &str, summary: String| {
        json!({"device": device, "address": ip, "kind": kind, "summary": summary,
               "ports": [], "rules": [], "considered": [], "notes": []})
    };

    if let Some(&peer) = c.by_ip.get(&ip) {
        if peer == device {
            return Some(answer("self", format!("{ip} is {name} itself.")));
        }
        let to = cx.device_name(peer);
        let open = view
            .and_then(|v| v.peers.get(&peer))
            .map(|a| ports(a, ip))
            .unwrap_or_default();
        let mut v = answer(
            if open.is_empty() { "blocked" } else { "device" },
            if open.is_empty() {
                format!("{ip} is {to}, and no rule lets {name} reach it.")
            } else {
                format!("Straight to {to} over the mesh.")
            },
        );
        v["peer"] = json!({"id": peer, "name": to, "online": cx.policy_device(peer).is_some_and(|d| d.online)});
        v["ports"] = json!(open);
        return Some(v);
    }
    let reserved = cx
        .snap
        .adapters
        .values()
        .flat_map(|nets| nets.values().map(|(_, pool)| *pool))
        .any(|pool| pool.contains(ip));
    if overlay.contains(ip) || reserved {
        return Some(answer(
            "unused",
            format!("{ip} is a ZenTrust address that no device has."),
        ));
    }

    // every route that covers the address, the most specific first
    let explained = explain(cx, device)?;
    let mut routes: Vec<(Ipv4Net, &Value)> = explained["routes"]
        .as_array()?
        .iter()
        .filter_map(|r| Some((r["destination"].as_str()?.parse().ok()?, r)))
        .filter(|(net, _): &(Ipv4Net, _)| net.covers(ip))
        .collect();
    routes.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));

    // the grant the client follows: the longest prefix it holds
    let held = view
        .into_iter()
        .flat_map(|v| &v.peers)
        .flat_map(|(id, a)| a.outbound.iter().map(move |g| (g.net, *id)))
        .filter(|(net, _)| net.prefix_len() > 0 && net.covers(ip))
        .max_by_key(|(net, id)| (net.prefix_len(), std::cmp::Reverse(*id)))
        .map(|(_, id)| id);
    let used = routes.iter().position(|(net, r)| {
        net.prefix_len() > 0
            && held.is_some_and(|gw| r["status"] == "granted" && r["gateway"] == json!(gw))
    });
    let own = routes
        .iter()
        .position(|(net, r)| net.prefix_len() > 0 && r["status"] == "self")
        .filter(|i| used.is_none_or(|u| i <= &u));

    let considered: Vec<Value> = routes
        .iter()
        .enumerate()
        .map(|(i, (net, r))| {
            let why = if own == Some(i) {
                r["reason"].as_str().unwrap_or_default().to_string()
            } else if net.prefix_len() == 0 {
                if r["status"] == "granted" {
                    "only for devices that were told to use this exit node".into()
                } else {
                    r["reason"].as_str().unwrap_or_default().to_string()
                }
            } else if own.is_none() && used == Some(i) {
                r["why_gateway"].as_str().unwrap_or_default().to_string()
            } else if r["status"] == "granted" {
                match used.or(own) {
                    Some(u) if u < i => format!("{} is more specific", routes[u].0),
                    _ => format!("no rule for this route includes {ip}"),
                }
            } else {
                r["reason"].as_str().unwrap_or_default().to_string()
            };
            json!({"destination": net.to_string(), "gateway": r["gateway"], "gateway_name": r["gateway_name"],
                   "used": own.or(used) == Some(i), "reason": why, "candidates": r["candidates"]})
        })
        .collect();

    let mut v = if let Some(i) = own {
        let net = routes[i].0;
        answer(
            "own_gateway",
            format!("{name} is a gateway of {net} itself, so it uses its own connection."),
        )
    } else if let Some(i) = used {
        let (net, r) = &routes[i];
        let gw: Uuid = r["gateway"].as_str()?.parse().ok()?;
        let gateway = cx.device_name(gw);
        let mut v = answer("gateway", format!("Through {gateway}, by the route {net}."));
        let open = view
            .and_then(|v| v.peers.get(&gw))
            .map(|a| ports(a, ip))
            .unwrap_or_default();
        let rules: Vec<&Value> = r["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|x| {
                cx.inputs.rules.iter().any(|rule| {
                    json!(rule.id) == x["id"]
                        && rule.action == Action::Allow
                        && rule
                            .dst
                            .iter()
                            .any(|d| matches!(d, Selector::Net(n) if n.covers(ip)))
                })
            })
            .collect();
        v["route"] = json!(net.to_string());
        v["peer"] = json!({"id": gw, "name": gateway, "online": cx.policy_device(gw).is_some_and(|d| d.online)});
        v["ports"] = json!(open);
        v["rules"] = json!(rules);
        v
    } else if routes.iter().any(|(net, _)| net.prefix_len() > 0) {
        answer(
            "blocked",
            if me.quarantined {
                format!("Not through ZenTrust: {name} is quarantined.")
            } else {
                format!("Not through ZenTrust: a route covers {ip}, but {name} may not use it.")
            },
        )
    } else {
        answer(
            "outside",
            format!(
                "Not through ZenTrust: no approved subnet route covers {ip}, so {name} uses its own network."
            ),
        )
    };
    v["considered"] = json!(considered);
    Some(v)
}
