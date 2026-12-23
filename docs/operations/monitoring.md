# Monitoring with Prometheus

The controller serves Prometheus metrics at `GET /metrics` on the admin
listener (port 9443 on the appliance, which the host firewall opens only to
the management network). Put the Prometheus server on that network.

## Credentials

`/metrics` needs an API token or a console session; any role may read it.
In the console an owner opens **API tokens** and creates a token with the
`auditor` role (read only) for the scraper. Tokens expire within a year:
`zentrust_api_tokens_expiring_soon` warns two weeks ahead.

## Scrape configuration

```yaml
scrape_configs:
  - job_name: zentrust
    scheme: https
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/zentrust.token   # ztk_..., mode 0600
    tls_config:
      # the console certificate: either your CA, or the appliance's own
      # self-signed certificate copied from /var/lib/zentrust/admin-tls.crt
      ca_file: /etc/prometheus/zentrust-admin.crt
      server_name: zentrust.example.internal
    static_configs:
      - targets: ["zentrust.example.internal:9443"]
```

## Metrics

No metric carries a user name, device name or address.

| Metric | Type | Meaning |
| --- | --- | --- |
| `zentrust_build_info{version}` | gauge | Controller version |
| `zentrust_database_up` | gauge | 1 if the controller could read its database for this scrape |
| `zentrust_devices{state}` | gauge | Devices by state: pending, approved, revoked |
| `zentrust_devices_connected` | gauge | Devices with an open control connection |
| `zentrust_devices_quarantined{reason}` | gauge | Devices cut off at the last recompute: `admin` or `posture` |
| `zentrust_devices_by_platform{platform}` | gauge | Approved devices: linux, windows, macos, other |
| `zentrust_devices_by_client_version{version}` | gauge | Approved devices by client version, for tracking upgrades |
| `zentrust_users{state}` | gauge | Users enabled and disabled |
| `zentrust_users_locked` | gauge | Users locked out after repeated failures right now |
| `zentrust_rules`, `zentrust_groups` | gauge | Counts |
| `zentrust_api_tokens_active` | gauge | Tokens neither revoked nor expired |
| `zentrust_api_tokens_expiring_soon` | gauge | Active tokens that expire within 14 days |
| `zentrust_access_requests_pending` | gauge | Just-in-time requests waiting for approval |
| `zentrust_database_size_bytes` | gauge | Size of the controller's database |
| `zentrust_policy_recomputes_total` | counter | Policy recomputes |
| `zentrust_policy_recompute_errors_total` | counter | Recomputes that failed |
| `zentrust_policy_recompute_seconds_total` | counter | Time spent recomputing |
| `zentrust_policy_last_recompute_timestamp_seconds` | gauge | Last successful recompute (Unix time) |
| `zentrust_maps_sent_total` | counter | Signed network maps sent |
| `zentrust_maps_undelivered_total` | counter | Maps dropped because a device was too slow |
| `zentrust_sign_in_failures_total` | counter | Wrong passwords or codes for existing users, console and devices |
| `zentrust_account_lockouts_total` | counter | Accounts locked after repeated failures |
| `zentrust_ldap_last_sync_timestamp_seconds` | gauge | Last LDAP sync applied successfully (0 if none since start) |
| `zentrust_appliance_report_timestamp_seconds` | gauge | When the appliance last reported its state (Unix time) |
| `zentrust_backup_newest_timestamp_seconds` | gauge | When the newest local backup was made, 0 if there is none |
| `zentrust_backup_last_run_ok` | gauge | 1 if the latest run of the daily backup succeeded |
| `zentrust_storage_free_bytes{volume}`, `zentrust_storage_size_bytes{volume}` | gauge | The appliance's volumes: system, database, backup |
| `zentrust_license_end_timestamp_seconds` | gauge | When the license ends, as the cloud last said |
| `zentrust_update_expires_timestamp_seconds` | gauge | When the signed update that waits expires |

Counters start from zero when the controller restarts. The metrics about the
appliance are left out when their value is not known, and off an appliance.

## Suggested alerts

```yaml
groups:
  - name: zentrust
    rules:
      - alert: ZenTrustDown
        expr: up{job="zentrust"} == 0 or zentrust_database_up == 0
        for: 2m
      - alert: ZenTrustPolicyStale
        # the controller recomputes at least once a minute
        expr: time() - zentrust_policy_last_recompute_timestamp_seconds > 300
      - alert: ZenTrustSignInFailures
        expr: increase(zentrust_sign_in_failures_total[10m]) > 20
      - alert: ZenTrustDevicesQuarantinedForPosture
        expr: zentrust_devices_quarantined{reason="posture"} > 0
        for: 30m
      - alert: ZenTrustTokenExpiring
        expr: zentrust_api_tokens_expiring_soon > 0
      - alert: ZenTrustApplianceSilent
        expr: time() - zentrust_appliance_report_timestamp_seconds > 600
      - alert: ZenTrustBackupFailed
        expr: zentrust_backup_last_run_ok == 0
      - alert: ZenTrustBackupMissed
        expr: time() - zentrust_backup_newest_timestamp_seconds > 26 * 3600
        for: 1h
      - alert: ZenTrustStorageLow
        expr: zentrust_storage_free_bytes / zentrust_storage_size_bytes < 0.15
        for: 10m
```

## Watch the controller from outside

A stopped controller sends nothing: no webhook, no email and no metrics. Only
something on another machine can notice. With Prometheus, `ZenTrustDown` above
does that. Without it, let any uptime monitor on the management network request
`https://<console address>:9443/api/oidc/info` every minute. It answers with
status 200 without a sign-in while the controller runs. Have the monitor alert
through its own channel after two minutes without that answer.

The controller can also send what needs an administrator by webhook or email,
without Prometheus: see [notifications](notifications.md).

Memory, the standby and the rest of the machine are better watched with the
Prometheus node exporter beside these metrics.
