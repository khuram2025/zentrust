# Windows membership and controller transport pilot

## Rollout

Existing profiles keep their original addresses and connection behavior. Start with two disposable Windows endpoints, an isolated gateway and an appliance with a verified off-host backup. Verify the management IPv4 reservation and the identity of the management interface before upgrading. If the saved address disappears, restore the reservation or correct the appliance configuration through the supported maintenance workflow. A failed upgrade can consume a release sequence. Preserve that counter and use a newer signed recovery package compatible with the actual database schema. Do not reapply the old manifest.

Use a staged controller first. Verify the signature, database version, installed build, service health, approved and pending memberships, route table and gateway startup before moving to a second machine. Before any signed offer, confirm the exact starting version and all required intermediate migrations. Keep endpoint updates limited to explicitly approved test stations.

## Membership addressing

The Windows service reads the machine-level string `MembershipProfile` in `HKLM\SOFTWARE\ZenTrust\Connect`. Set it to the primary 16-character network ID of the active test profile and restart Connect during a planned maintenance window. The CLI equivalent is `zt-node up --primary-network <id>`. Restore the legacy mode by clearing the setting and restarting. Save profile data before the trial. No identity reset or re-enrollment is required.

The new profile uses one adapter per validated membership from the same signed controller map. It does not run multiple controllers simultaneously. The internal transport identity and address remain available to the protocol for compatibility. The primary network carries global routes. A network-specific route requires the named membership and signed route scope. A missing primary, overlapping address pools, duplicate adapter aliases or incompatible lockdown policy stops traffic. Overlapping routed prefixes are withheld. Exit nodes, gateway mode and lockdown profiles should remain in the legacy mode. Windows checks the actual adapter address and route table before indicating a synchronized profile.

Test network-to-network isolation, a withdrawn grant, wrong-source traffic, host route changes, overlap with physical interfaces, expiry of the signed map, DNS policy, blocked devices and recovery. Confirm the Windows routing table after the adapter is removed and after a reboot.

## Direct and relayed access

The default endpoint is the authenticated outbound tunnel. A gateway administrator may provision a file named `direct-<tenant>` in the directory state folder containing a single approved public IPv4 address. For new profiles bound to a controller identity the authenticated resolution includes the optional device endpoint on TCP 8443. The agent rejects redirects, management ports and non-public addresses. The Rust device channel verifies its existing pin using hybrid TLS 1.3. The agent can fall back before transmitting a request. If a direct session fails after sending data, the node must open a new session. This supports an explicitly published public address and a NAT relay. It does not punch through arbitrary NATs or infer public reachability from the IP of a proxy.

Enable multiplexing only where the gateway and the connector have a compatible Python h2 installation. The gateway switch is `ZT_H2_LINK=1`. The appliance reads an optional administrator-owned `/etc/zentrust/transport.json`, for example `{"multiplex":true,"regions":[]}`. Without the opt-in the existing connection pool remains in use. Restrict the file to system administrators for writing and allow the connector service to read it. Upgrade the gateway before enabling carriers on a test connector. A carrier provides up to 48 streams. Three carriers and the legacy reserve share the per-controller capacity limit. Turn the connector option off before disabling the gateway route.

Optional secondary URLs must be approved HTTPS subdomains of Zentryc at `/zt-cloud/v1`. Configure the same trusted addresses in the protected Windows link profile as a comma-separated `regions` value. Regional gateways must share a consistent source of tenant, network, nonce, lease and revocation state. The two local gateway tests share a disposable database. Do not use a copied SQLite database as a production identity service or assume regional redundancy from this test.

## Isolated offer control

The gateway looks for an administrator-managed `pilot-<tenant>.json` in its state directory. The record requires the exact authenticated `tenant`, installed version in `from`, positive integer `sequence`, `paused` set to false, UTC epoch expiry in `until`, and signed metadata digest in `manifest_sha256`. Stage the complete immutable `controller-<sequence>` directory first. A digest mismatch stops delivery. A different tenant or starting version follows the normal prerequisite chain. Pause or remove the pilot record to stop new offers. A controller still enforces release signature, target, schema, backup and rollback protections. The pilot record cannot authorize an unsigned installation.

## Test coverage and limitations

Run the registration suite with the pinned test dependencies, then run `python services/registration/scale_links.py`. The latter simulates concurrent HTTP/2 stream exchanges in memory. It does not measure Internet throughput, full client enrollment, CPU saturation or physical regional failover. The single-tenant cap remains 256 gateway slots. Check the two Windows machines with `packaging/windows/tests/Test-Sync.ps1` and the discovery checks. The Rust `device_channel` example consumes the endpoint and existing public controller pin as two lines of standard input. It generates a temporary client identity for the handshake and sends no application data.
