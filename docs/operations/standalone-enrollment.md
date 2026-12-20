# Standalone enrollment in 0.0.38-1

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
