//! LAN lockdown and kill switch required from the appliance.

use serde_json::json;
use zt_controller::testing;
use zt_wire::control::Lockdown;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_choose_devices_that_must_lock_down() {
    let Some(db) = testing::fresh_database().await else {
        return;
    };
    let ctl = testing::controller(db.clone()).await;
    let owner = zt_controller::create_user(&db, "owner", "correct horse 123", Some("owner"))
        .await
        .unwrap();
    let cookie = testing::session_cookie(&ctl.app, owner).await;
    let call = |m: &'static str, p: &'static str, b: Option<serde_json::Value>| {
        let cookie = cookie.clone();
        let ctl = &ctl;
        async move { testing::admin_call(ctl, m, p, Some(&cookie), b).await }
    };
    let (_, mut st) = call("GET", "/api/settings", None).await;
    assert_eq!(st["lockdown_lan"], json!([]));
    for bad in [
        json!(["net:10.0.0.0/8"]),
        json!(["group:"]),
        json!(["laptops"]),
    ] {
        st["lockdown_lan"] = bad.clone();
        assert_eq!(
            call("PUT", "/api/settings", Some(st.clone())).await.0,
            400,
            "{bad}"
        );
    }
    st["lockdown_lan"] = json!(["tag:kiosk"]);
    st["lockdown_kill_switch"] = json!(["tag:kiosk", "tag:contractor"]);
    let (s, e) = call("PUT", "/api/settings", Some(st)).await;
    assert_eq!(s, 204, "{e}");

    for (n, tag) in ["kiosk", "contractor", "server"].into_iter().enumerate() {
        sqlx::query(
            "INSERT INTO devices (id, name, wg_key, disco_key, identity_key, overlay_ip, tags, state, created_at)
             VALUES ($1, $2, $3, $3, $4, $5, $6, 'approved', 0)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(tag)
        .bind(vec![n as u8 + 1; 32])
        .bind(vec![n as u8 + 10; 32])
        .bind(0x6440_0010_i64 + n as i64)
        .bind(vec![tag.to_string()])
        .execute(&ctl.app.db)
        .await
        .unwrap();
    }
    let snap = zt_controller::db::snapshot(&ctl.app.db).await.unwrap();
    let settings = zt_controller::db::settings(&ctl.app.db).await.unwrap();
    let inputs = zt_controller::policy::build(&snap, 300, &Default::default(), 0);
    let of = |name: &str| {
        let d = snap.devices.values().find(|d| d.name == name).unwrap();
        let dev = inputs.devices.iter().find(|x| x.id == d.id).unwrap();
        zt_controller::policy::lockdown_for(&settings, dev)
    };
    assert_eq!(
        of("kiosk"),
        Some(Lockdown {
            lan: true,
            kill_switch: true
        })
    );
    assert_eq!(
        of("contractor"),
        Some(Lockdown {
            lan: false,
            kill_switch: true
        })
    );
    assert_eq!(of("server"), None);
    ctl.abort();
}
