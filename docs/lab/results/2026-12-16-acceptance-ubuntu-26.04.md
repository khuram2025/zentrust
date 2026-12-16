| Step | Result | Kind | Seconds | Detail |
| --- | --- | --- | --- | --- |
| appliance: services, hardening and TPM-sealed keys | PASS | real | 21.8 | {"os": "Ubuntu 26.04.1 LTS", "kernel": "7.0.0-48-generic", "apparmor": "enforce", "keys": "sealed to TPM 2.0 (swtpm)", "systemd_exposure": "1.6 OK \ud83d\ude42"} |
| MFA: owner sets up TOTP; sign-in without a code is refused | PASS | real | 12.2 | {"sign_in_without_code": "refused", "wrong_code": "refused", "with_code": "allowed", "api_token": "created (1 day, owner)"} |
| RBAC: an auditor can read but not change anything | PASS | real | 7.9 | {"auditor_read": 200, "auditor_writes": {"create group": 403, "create rule": 403, "create setup key": 403, "change settings": 403}, "post_without_csrf_header": 403} |
| setup keys and default-deny policy | PASS | real | 0.8 | {"rules": ["tag:lab -> tag:lab icmp"], "devices_tagged_other": "no rule"} |
| clean install and enrolment of three Linux clients behind NAT | PASS | real | 7.9 | {"enrol_to_up_seconds": {"a": 2.4, "b": 2.4, "c": 2.3}, "client_version": "zt-node 0.0.1", "overlay": "assigned"} |
| direct peer-to-peer path through two NATs | PASS | simulated | 1.8 | {"direct_after_seconds": 0.2, "path": "direct 203.0.113.12:41641", "post_quantum_psk": true} |
| default deny: no rule, no traffic | PASS | real | 7.4 | {"pings": {"c->a": false, "a->c": false, "c->b": false}, "peers_visible_to_c": []} |
| isolation rule wins over an allow rule | PASS | real | 8.9 | {"allow_took_seconds": 3.2, "isolation_took_seconds": 3.2} |
| time-limited access ends on time, enforced by the client | PASS | real | 41.6 | {"ended_seconds_after_valid_until": 2.2, "controller_reachable_from_a": false} |
| health checks pushed from the appliance; failing a required check quarantines | PASS | real | 38.3 | {"quarantined_after_seconds": 0.3, "reason": "fails required posture: lab-compliance", "released_after_fix_seconds": 28.6, "manual_quarantine": "works"} |
| relay fallback when the direct path is blocked, and back | PASS | simulated | 8.6 | {"relay_after_seconds": 6.7, "back_to_direct_seconds": 1.2} |
| roaming: NAT A's public address changes | PASS | simulated | 10.5 | {"old_public_address": "203.0.113.11", "new_public_address": "203.0.113.21", "traffic_back_seconds": 9.4, "direct_at_new_address_seconds": 0.1, "path": "direct 203.0.113.21:41641"} |
| revocation removes a device from its peers within seconds | PASS | real | 3.2 | {"peer_removed_seconds": 0.8, "b_state": "revoked", "b_peers": 0, "b_client_exited": false} |
| re-enrol the revoked device | PASS | real | 2.5 | {} |
| backup, simulated loss of the appliance's data, restore | PASS | real | 106.7 | {"backup": "encrypted, made by the daily backup unit", "devices_before": 4, "devices_after": 4, "pin_unchanged": true} |
| upgrade: appliance package in place, then a signed client update offered from the console | PASS | real | 149.3 | {"appliance": "zt-controller 0.0.1 -> zt-controller 0.0.2", "appliance_back_seconds": 87.5, "devices_kept": 4, "client_update_staged_seconds": 2.2, "client": "zt-node 0.0.2", "signature": "lab release key, checked when staged and again at install", "note": "apply-update run by hand: the client containers have no systemd to start zentrust-update.path"} |
