# Installing the Windows and macOS clients

## Windows

1. Install `zentrust-node.msi` (as an administrator). It installs
   `C:\Program Files\ZenTrust\zt-node.exe`, the Wintun driver and the
   `ZenTrust` service, and creates `C:\ProgramData\ZenTrust` readable by
   SYSTEM and Administrators only.
2. Enrol from an administrator prompt, for example
   `zt-node --tpm platform enrol --controller https://zentrust.example.com:8443 --pin sha256/...`.
   Without `--user` or `--setup-key` it shows a code to enter in the
   console under My devices. The service notices the enrolment within a
   few seconds and joins the mesh.
3. `zt-node status` (administrator) shows the node's state.

Keys are sealed to the TPM by default. On a machine without a TPM, install
with the service arguments changed and enrol without `--tpm`:

    msiexec /i zentrust-node.msi ZT_SERVICE_ARGS="up --windows-service"

Logs: `C:\ProgramData\ZenTrust\node.log`. Mass deployment: the MSI is
silent-install friendly (`/qn`) for Intune, SCCM or Group Policy.

## macOS

1. Install `zentrust-node.pkg`. It installs `/usr/local/bin/zt-node` and the
   launch daemon `com.zentrust.node`.
2. Enrol: `sudo zt-node enrol --controller https://... --pin sha256/...`.
   launchd starts the client as soon as the enrolment exists.
3. `sudo zt-node status`.

Logs: `/Library/Logs/ZenTrust/node.log`. State:
`/Library/Application Support/ZenTrust` (root only). Gateway mode
(advertising routes) is Linux only.

## Linux

`apt install ./zentrust-node_*.deb`, enrol with `sudo zt-node enrol ...`
(add `--tpm device:/dev/tpmrm0` on builds with TPM support), then
`sudo systemctl enable --now zentrust-node`. Members of the
`zentrust-users` group can run `zt-node status` without sudo.
