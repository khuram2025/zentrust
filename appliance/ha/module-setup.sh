#!/bin/bash
# Install as /usr/lib/dracut/modules.d/97ztunlock/module-setup.sh.
check() { [[ -s /etc/zt-luks-id ]] || return 1; }
depends() {
    if [[ -f /etc/zentrust/tpm-unlock ]]; then
        echo "systemd crypt tpm2-tss"
    else
        echo "systemd crypt"
    fi
}
installkernel() { instmods dm_crypt dm_mod ext4 vmw_pvscsi mptspi 8250 8250_pci || true; }
install() {
    : "${moddir:?}" "${systemdsystemunitdir:?}" "${initdir:?}"
    inst_multiple cryptsetup stty seq cat sleep /usr/lib/systemd/systemd-cryptsetup
    if [[ -f /etc/zentrust/tpm-unlock ]]; then
        inst_simple /etc/zentrust/tpm-unlock
        inst_simple "$moddir/tpm-open" /usr/lib/zt-tpm-open
    else
        inst_binary /usr/lib/zt-uart
    fi
    inst_simple /etc/zt-luks-id
    inst_simple "$moddir/initrd-unlock" /usr/lib/zt-unlock
    inst_simple "$moddir/zt-unlock.service" "$systemdsystemunitdir/zt-unlock.service"
    mkdir -p "$initdir/etc/systemd/system/sysinit.target.wants"
    ln -s "$systemdsystemunitdir/zt-unlock.service" "$initdir/etc/systemd/system/sysinit.target.wants/zt-unlock.service"
}
