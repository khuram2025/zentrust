# ZenTrust Connect Windows releases

Connect 0.0.48 supports the cloud directory and earlier HA station gateway. The Windows x64 Connect MSI has its own product identity and service. Keep the independent ZenTrust node installer and its update channel separate.

## Ask a device to check Zentryc

On controller 0.0.46-1 or later, open **Client updates** as an administrator. Choose an approved, connected Windows device and select **Update from Zentryc**. Confirm the device name. The service needs Connect 0.0.46 or later. For earlier versions use the existing automatic check or the signed installer from the [release portal](https://zentryc.com/ota/zentrust/).

The authenticated connection carries a request ID. The Windows service contacts its fixed Zentryc endpoint using the active profile. It checks the signed stable offer, version, package hash and publisher. The device must be eligible for the rollout. Controller-only policy blocks internet checks. If automatic updates are off, approve the installation locally. A pending restart needs a local decision. Allow a minute before requesting another check.

The device may disconnect during installation. Verify the version and connection after it returns. The trigger expires and is never queued for offline devices. The separate upload feature uses the controller's local release keys. A controller without those keys can still request a portal check.

## Reconnecting on Windows in 0.0.48

When a Windows uplink returns or changes, Connect requests a new controller session immediately. A change interrupts an in-progress control connection or retry delay. The tunnel process stays running. The timing still depends on address assignment, controller reachability and Windows applying the settings.

* **Reconnecting** means the service cannot see an active uplink.
* **Syncing** means the service is waiting for the controller's signed configuration or for Windows to apply it. A valid cached map alone cannot complete a new session.
* **Working offline** (from 0.0.65) means there has been no connection to the controller for ten seconds and the last signed policy is still valid. A connection that goes silent is given up after 13 seconds, or 20 through a gateway, so the state can appear half a minute after the last answer. The window shows until when. Devices, DNS and routes under that policy keep working.
* **Policy expired** (from 0.0.65) means that time has passed. Access through ZenTrust stops until the controller answers with a new policy. If it answers and the state stays, check the date and time of the computer.
* **Connected** means Connect has accepted a fresh map for this connection and checked its managed DNS rules and gateway routes in Windows. Applications may still cache previous DNS answers.

For a reconnect test, disconnect the physical or virtual uplink, publish a scoped route, DNS access and split DNS rule on the controller, then reconnect. Check the tray, the route on the Connect adapter, the Windows DNS policy and a normal lookup. Repeat with all three settings removed while offline. Confirm that unrelated names and routes are unchanged. A controller Online indicator only establishes that a control session exists.

## Devices and restart controls in 0.0.47

On controller 0.0.47-1 or later, administrators can also select **Update** on the Devices row. Check the name and installed version first. Devices with Connect 0.0.46 or later can handle the request. A successful in-place installation restarts the service, so the row can temporarily show Offline. Confirm the same device returns Online with the expected version. A device that stays offline may require local troubleshooting.

The Connect service starts automatically with Windows. The tray launches at sign-in. If Windows Installer requires a reboot, the tray offers **Restart now**, **Later** and **Schedule restart**. Save work before confirming. Changes may require administrator approval. A scheduled restart can be cancelled. The service skips a missed schedule after a minute. The tray from 0.0.46 can remain open through an upgrade. Exit and reopen the tray or sign in again to pick up the new UI.

## Per-network split DNS

Under **Networks**, open the network and select **DNS**. An administrator with both groups and rules permissions can save up to 16 domain and IPv4 resolver pairs. Type the bare domain without a wildcard. Each rule covers the exact domain and descendants. Verify the resolver is reachable, including route and policy for UDP and TCP port 53. Saving an empty list withdraws the rules. Check the network activity log for changes.

The controller distributes this configuration in signed maps to approved Connect members outside quarantine. Windows Connect 0.0.47 uses only the active profile's rules. It manages Windows NRPT entries tagged `ZenTrust Connect split DNS v1` and leaves unrelated entries alone. Local rules can conflict with Group Policy. Check `Get-DnsClientNrptPolicy -Effective`, `Resolve-DnsName` and the Connect tray. Applications using an independent resolver can ignore the Windows DNS policy.

## Transition and verification

Older lab builds pin the lab MSI certificate. Perform one administrator-approved in-place install of the signed MSI on each eligible machine. Verify backups and the official SHA-256 first. Install on one machine at a time, keep the protected profile, and check the device ID and connectivity after each installation. Reopen the tray after an upgrade if it is still running the previous version. Do not import lab certificates or disable SmartScreen. Microsoft describes the [reputation checks for new binaries](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation).

Validate the MSI and the installed ConnectService.exe, ZenTrustConnect.exe, ZenTrust.AgentLink.exe and zt-node.exe using SignTool with `verify /pa /all /tw`. Expect a trusted Zentryc LLC signature and timestamp. Wintun retains the driver's own publisher signature.

## Build and maintain an offer

1. Increment the node version in Cargo.toml and Cargo.lock. Build with the pinned toolchain using `cargo build --release --locked -p zt-node --bin zt-node`. Use a fresh, private output directory.
2. Run [build-connect.ps1](../../packaging/windows/build-connect.ps1) with the matching Version, Agent, verified Wintun distribution, x64 SignTool, WiX 5, UiExtension, Destination and [Microsoft Artifact Signing Dlib and Metadata](https://learn.microsoft.com/azure/trusted-signing/how-to-signing-integrations). Supply the certificate store thumbprint of the existing RSA manifest certificate as SignerId. The Microsoft signing account must have an active public trust profile. Keep the separate -Lab mode isolated.
3. The script signs and timestamps every product executable, builds and signs the MSI, then signs the exact UTF-8 manifest bytes with the manifest key. Clients pin the manifest certificate independently of the rotating Microsoft signing leaf. Keep the manifest private key in protected custody. Plan a transition while the old key can still authorize a new verifier. Loss of that key requires a manual reinstall if no transition has shipped.
4. Stage exactly three files together. Rename the signed MSI to `agent.msi` and keep `release.json` and `release.sig` unchanged. A signed offer lasts 30 days. Before it expires, publish a newer release or use [Refresh-ConnectOffer.ps1](../../packaging/windows/Refresh-ConnectOffer.ps1) with Release, a new Destination and the same SignerId to renew a verified offer without rebuilding the MSI. Update each rollout expiry as well. Expired offers fail closed. Already installed clients can take a later valid release.
5. Compile the [release test](../../packaging/windows/tests/ReleaseTest.cs) with the x64 .NET Framework compiler into the private bin directory beside ConnectService.exe. Pass the build directory to the test executable. Also run [Test-Restart.ps1](../../packaging/windows/tests/Test-Restart.ps1), [Test-Control.ps1](../../packaging/windows/tests/Test-Control.ps1), [Test-Bridge.ps1](../../packaging/windows/tests/Test-Bridge.ps1), Test-Sync.ps1 and Test-TrayUpgrade.ps1 from the same folder. Keep test executables out of packages.

## Distribution

- **Controller** — Deploy a controller build containing the Connect feed route. Place the three files under `connect-stable` directly inside its state directory. Use a real, operator-owned directory readable by the controller service. Prepare and verify a complete replacement outside the live directory before switching. GET requests to `/v1/connect-feed/{file}` require the enrolled device certificate and approved state. The agent reuses the pinned device channel. Remove the directory to withdraw the offer. This serves all approved devices on that controller. The older console bootstrap catalog is independent.
- **Cloud directory** — Route the HTTPS prefix `/zt-cloud/v1/feed/agent/stable/` to the station feed service at `/feed/agent/stable/`. Under its release root place the three files in `stable/<version>/`. Atomically replace `stable/policy.json` with version, paused, until (Unix seconds), tenants and stations. Both lists must explicitly allow the active profile. Require a live network and valid lease. Maintain the existing lab policy separately.
- **Earlier HA gateway** — Place the files under `agent/stable/<version>/` in the gateway release root. Update only `agent.stable` in rollout.json with version, paused, until and the approved member cohort. The existing lab pause switch controls the lab channel. To withdraw stable, set its own paused flag or remove the offer.

In combined mode withdraw all affected offers to stop a rollout. A client can choose the other source when one is unavailable. Controller-only selection restricts update traffic to the enrolled device channel. Hosted profiles may still depend on Zentryc for discovery and transport. A missing package, signature failure or hash mismatch leaves the installed version in place. Investigate the service status and the installer log in the active protected profile's Packages directory. Recover with a corrected higher version or restore the approved backup.
