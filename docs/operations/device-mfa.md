# Device verification with ZenTrust Connect 0.0.62

## Rollout

1. Keep an administrator session and local console available. Take and verify an off-appliance backup. Update standalone controllers to 0.0.61-1 before installing sequence 42. The 0.0.62-1 update adds schema 27. Recovery across this upgrade requires a matching database backup.
2. Upgrade interactive Windows machines to Connect 0.0.62. Older clients cannot display the verification prompt. Machine identities enrolled with setup keys and dedicated appliance gateways use certificate authentication and retain their existing access policy. Restrict setup keys and monitor their use.
3. Under System → Sign-in set the HTTPS console address to the trusted origin users can reach before joining the mesh. Use a trusted certificate and a stable DNS name when using passkeys. Preserve management restrictions. The registration tunnel carries the agent protocol. It does not publish the web console. Keep a separate approved path for web sign-in.
4. Approve only recognized devices and memberships. Under System → Device MFA link each unassigned Network ID device to the correct user. Linking applies that user's group permissions. Confirm the device identifier before linking. An unassigned device has no user proof. Re-enroll if ownership changes.
5. Start with Optional and one device or network requirement. Review the user experience, then select Adaptive and apply. Off preserves the existing console, enrollment, health and firewall controls. This upgrade does not turn on network enforcement automatically. Switching modes or accepted methods clears existing grants.

## Session rules

Required and Adaptive cover every interactive device. Optional requires verification only for targeted scopes and MFA-protected rules. An unassigned device is held when group requirements are in effect. The shortest applicable cap across approved memberships, groups and the device governs the whole computer. A new approved membership requires a fresh proof. A device associated with multiple networks uses one verification and the shortest session on all of them.

Standard access lasts 24 hours. Administrators have an eight-hour maximum. Adaptive mode lets an owner approve a managed non-administrator computer for up to seven days. Reverify to extend the session. Use a separate recent MFA requirement of 0.5 hours on sensitive firewall rules. Review overlapping grants and default member access. A broader allow rule can provide another path.

The owner can revoke a verified session from the device list. Adaptive mode also ends a session on quarantine or a positive identity.risk event submitted by an authorized signal provider. Use an event on detection rather than repeating the same alert every minute. ZenTrust does not infer a person's location from tunnel or NAT addresses. No external risk provider is configured automatically. Block a known compromised computer under Devices. Revocation reaches connected clients on policy refresh. Disconnected clients remain subject to their signed map lifetime.

## User flow

Join with the Network ID and wait for approval. Choose Verify now in Connect. Select Open browser and confirm the HTTPS controller name. If the address has not been configured, visit the known controller and open Request access. Never send a device code to another person.

Use the assigned account. On first use scan the QR code in Sign-in and passkeys with a TOTP app such as Google Authenticator or Microsoft Authenticator. An administrator can separately require MFA for console sign-in. Supported alternatives include user-verified passkeys and an existing MFA-enabled SSO connection. Configure and test your identity provider's MFA requirements before restricting the method.

Enter the 16-character device code in Verify a computer. A successful factor in the last three minutes can authorize one computer. Otherwise enter a new authenticator code or sign out and back in with the required method. Device codes expire within ten minutes. A verified client reconnects without another prompt until the expiry or revocation. Connect warns when 30 minutes or less remain. The session belongs to the device and assigned account, so use dedicated profiles on individually managed computers. A Windows desktop user switch is not a separate ZenTrust identity.

Under Sign-in and passkeys, generate recovery codes with a fresh factor. Store them offline. Each code works once with the account password for console recovery and cannot authorize a new network session. Ask the administrator to reset a lost authenticator. Password and authenticator changes invalidate device verification and recovery codes. Changing the MFA policy never replaces the device certificate.
