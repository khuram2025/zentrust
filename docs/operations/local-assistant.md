# Security assistant

Open **Monitor → Assistant** with a console role that can view controller
records. The old `/security-assistant` address opens this tab. Choose a
device in the selector, or keep **All devices**. Names in a question do
not select a device. Ask again to refresh an answer. A result reflects the
time of the lookup.

| Question | Scope and next step |
| --- | --- |
| Check access | Inspect quarantine or restrictions and follow **Policy → Test access** for a specific connection. |
| Show inventory | Select a device and review **Software** and **Health**. See [inventory limits](windows-and-macos-clients.md). |
| Inspect routes | Review advertised and approved prefixes. Open **Routing → Test a path** to investigate delivery. |
| Review health | Review the last client report and open assigned checks. Missing evidence does not establish compliance. |
| Recent activity | See the latest controller-wide event and open **Monitor → Activity**. |
| Preview a change | Go to **Test access** or **Pending changes**. Asking the question runs no simulation or change. |

**Guided lookup** uses built-in topics when a model is absent or unavailable.
The assistant reads permitted controller records through the current session.
Every linked page independently checks permissions. A request to approve a
rule or change routes can show links only. Hosted AI, automated remediation
and additional data sources require separate review.

## Optional local question classification

The security assistant works with the admin API on the controller. To enable free-text intent classification on Linux, install llama-server with Unix socket support (tested with Ubuntu llama.cpp-tools build 8681). No hosted provider or API key is required.

1. Review the [Qwen 2.5 0.5B Instruct GGUF model and license](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/tree/9217f5db79a29953eb74d5343926648285ec7e67). Obtain the Q4_K_M file at that revision. Verify SHA-256 `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db` before installation. The packages do not include weights.
2. Install the verified file at `/usr/local/share/zentrust-ai/qwen.gguf`, readable by the service and writable only by root. Install the unit below as `/etc/systemd/system/zentrust-ai.service` on the controller host. Use a dedicated controller group.
3. Run `systemctl daemon-reload` and `systemctl enable --now zentrust-ai.service`. Verify the socket is accessible by the controller and inaccessible to unrelated users. Ask a question from Security assistant and look for the Local AI indicator.
4. To disable inference, run `systemctl disable --now zentrust-ai.service`. The UI labels the remaining guided lookups. A busy model or an eight-second timeout also selects this fallback.

```ini
[Unit]
Description=ZenTrust local question classifier
After=local-fs.target
[Service]
DynamicUser=yes
Group=zentrust
RuntimeDirectory=zentrust-ai
RuntimeDirectoryMode=0750
UMask=0007
ExecStart=/usr/bin/llama-server -m /usr/local/share/zentrust-ai/qwen.gguf --host /run/zentrust-ai/model.sock -c 2048 -t 2 -np 1 --no-webui --no-slots --log-disable
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ProtectHome=yes
ProtectSystem=strict
InaccessiblePaths=-/var/lib/zentrust -/etc/zentrust -/var/backups
PrivateTmp=yes
NoNewPrivileges=yes
MemoryMax=1800M
CPUQuota=175%
Restart=on-failure
[Install]
WantedBy=multi-user.target
```

The model receives only the question supplied by the operator. Never put secrets in the question. The classifier chooses one of seven topics. The controller returns the corresponding letter. Known prompts and phrases have deterministic routing. The browser retrieves evidence from the authenticated controller session and links to the applicable records. The model cannot submit commands or change access. Review the question and selected devices before acting on guidance.

## Related operations

- Live topology relies on agent 0.0.29 or later. It shows the path selected by each reporting endpoint. A missing report is unknown. A selected relay alone does not prove that packets were delivered.
- Preview impact evaluates the current snapshot with one proposed change. Results can change with schedules, health reports or concurrent edits. Preview again before saving.
- Remediation requests a fresh evaluation of assigned agent checks. A failed check shortens the normal retry interval to at most a minute. Only eligible grants are restored. Manual quarantine requires an administrator to release it. This feature does not install software or modify endpoint configuration.
