# Standalone enrollment in 0.0.39

Import a new OVA per controller. Do not duplicate a configured VM. Completing setup in standalone mode creates a controller-specific Ed25519 key. Only its public identity, TLS pin, discovery-enabled network IDs, controller and client versions and operational metadata go to the directory. Existing HA and manually enrolled systems retain their provisioning.

## Trial and updates

The first successful registration starts one full 15-day trial per controller identity. Neither rebooting nor pausing resets it. Confirm the ID, check-in time and expiry under **System → Cloud and license**. The controller retries every 30 seconds. Allow outbound DNS, time synchronization and HTTPS with WebSockets on TCP 443. A stale lease expires after 130 seconds. After expiry or revocation, hosted discovery, remote device connections and stable feed checks stop. Local administration and recovery remain available. Existing peer sessions may remain until policy expiry.

Use **Updates** to check the signed stable feed. Confirm the target is a standalone system, download the encrypted backup, verify the saved copy and confirm the release. Never use a standalone-only package for rolling HA. A heartbeat refreshes the reported version.

## Joining a network

1. Choose a non-overlapping subnet per network and enable discovery on the network's **Access** tab. Wait for the 16-character ID to appear under **System → Cloud and license**. An unpublished or conflicting ID must be resolved before handing it out.
2. Install the signed ZenTrust Connect 0.0.44 or later MSI on an approved Windows machine. Verify the Zentryc LLC publisher and MSI hash. Open **Start → ZenTrust Connect**, enter the 16-character Network ID and select **Join network**. Windows may ask for permission to change the machine profile. Connect discovers the controller over HTTPS without asking for the controller address or its administrator password.
3. Verify device identity under **Devices**, especially when machines share names. Approve the device and the network membership separately. Review reported posture and give only the access required.
4. Check the virtual address, applied policy and actual peer traffic. The hosted outbound connection carries the pinned device API. Peer traffic needs a working direct UDP path or a separately configured compatible relay. A successful registration alone does not establish peer reachability.

Use **Disconnect** to suspend the hosted path. Use **Reconnect** to restore a valid registration. Turning off discovery withdraws the hosted route for that network, including existing remote users. Review that impact first.

## Windows status, switching and updates

The service starts at boot. The blue shield appears in the notification area at sign-in. Click the shield to see status, or right-click it and choose **Connection details**. Closing the window keeps the tray running. **Exit tray** closes the desktop app while the service continues to run.

For an enrolled machine, enter another ID or choose a saved ID and confirm **Switch network**. Only one Connect profile runs at a time. Switching to a new network can pause access while its owner approves the device and membership. Switch back using the saved ID list if needed. If discovery fails, check the published ID, registration lease, outbound HTTPS and WebSocket access.

Use **Check now** and **Install update** for a manual update. **Automatic updates** is enabled by default and keeps an existing explicit off setting. An enrolled machine checks shortly after service start or profile switch and then every six hours. A failed check retries after 30 minutes. **Update source** selects both sources, the controller alone or zentryc.com alone. In combined mode the newest verified offer wins, with the controller preferred on a tie. A missing or unauthorized feed cannot establish that a machine is current.

Access may briefly disconnect while the signed MSI replaces the service. When Windows requires a restart, select **Plan restart** to choose a local time within seven days, or **Later** to defer. Use **Cancel restart** to remove a schedule. A scheduled restart can affect all sessions. Save work first. A missed restart by a minute or more is discarded. See [Connect releases](connect-releases.md) for the transition from lab builds, signing and distribution.

## Legacy enrollment in 0.0.38-1

The standalone wizard enrolls authorized pilot appliances on the lab channel. Stable channel provisioning is handled by the release operator. Stable sequence 19 targets standalone controllers. The designated HA lab pair remains on sequence 18 for 0.0.37-3. Existing appliances keep their login accounts and passwords after an update. The setup account applies to fresh imports of the new OVA. Keep an administrator at the VMware console until the browser and any enabled SSH access work from the selected management workstation. Use a fresh import and a unique identity for each instance. HA pairs use their existing managed configuration.

## Address setup

1. Select the management adapter by MAC address during [first start](first-start.md). Choose a reserved DHCP address or set an unused static IPv4 address outside the dynamic pool. Record the prefix, default gateway and DNS server. Confirm the console trial within 90 seconds.
2. Complete browser pairing on port 9444. Open the web console on port 9443 and sign in as owner. Use MFA if enabled. Under **Appliance → Management address → Configure static IPv4**, review the controller address. The browser keeps this address to preserve the controller's certificates and client configuration. Choose a different address during console provisioning.
3. Enter a prefix length, same-subnet gateway and DNS server. Select **Test static settings**. From the trusted workstation reconnect to the browser, check SSH and confirm DNS resolution with `getent hosts zentryc.com` on the appliance. Use **Keep settings** only when all checks pass. Choose **Revert now** or allow the trial to expire to restore the previous plan.
4. Confirm with `ip -br -4 addr`, `ip route` and `resolvectl status`. The runtime plan lives under /run during the trial. On reboot the appliance uses the last saved plan. To recover from a lost connection, check the current address and network status on the VMware console before taking any action.

## Enrollment and tunnel

1. Use the activation code from the download receipt under **Appliance → Register controller**. Verify the displayed ID and recent check-in. Keep the ID private.
2. In **Managed services** choose **Prepare enrollment**, then **Download request**. Transfer that JSON to the authorized operator over a trusted channel. It contains the controller ID, public key and digest of the agent certificate pin. The private key stays on the VM.
3. The operator verifies the request against the entitled controller and provisions an isolated tenant as described in the [gateway guide](../../services/registration/README.md). Use the pre-provisioned identity named `controller`, the request's public key and pin digest, a unique network, and distinct member and signing keys. Use `approval.approve(request, config, tenant, issuer, release_public_key, approver)` on the offline signer. The approver must correspond to the trusted evaluation verification key. Deliver the returned JSON privately. Never include private keys in either file.
4. Choose **Import signed approval** and confirm within five minutes. If the approval expires, obtain a newly signed approval for the same request. The lab channel provides signed offers to eligible controllers. It requires an operator to confirm each installation.
5. Choose **Enable tunnel**. Check for a verified lease and test from each activated endpoint. The outgoing WSS connection carries encrypted device API sessions to the local listener on port 8443. Keep management ports private. Agent access requires a separately approved profile and enrollment. The tunnel does not forward arbitrary traffic, create firewall rules or guarantee a direct mesh path through every NAT.
6. From **Devices**, verify both enrollment and compliance. Validate a permitted flow and a blocked flow on an isolated network. Check the device software inventory before making health checks mandatory.

## Updates and retirement

Select **Software updates → Check for updates**. Check the installed and offered versions. Create an encrypted backup, download it off the VM and select the same file under **Verify saved copy**. Keep recovery material separately. Confirm the exact core or Ubuntu package version. After a restart check the installed version, tunnel lease, client compliance, audit and service health. Create a fresh verified backup for each change. The Ubuntu channel supports selected installed packages only.

**Stop tunnel** closes the managed endpoint connection. Signed update checks remain available. For retirement, remove agent enrollment on the test endpoints, select **Leave managed services** and **Disconnect** while the controller can reach Zentryc. Have the gateway operator revoke the tenant identities and close its route. Protect retained backups and keep public deployment separate from lab validation.
