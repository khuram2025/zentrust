#!/bin/bash
# Build in an empty output directory as an unprivileged Linux account.
# This base digest pins both the root partition offset and the cloud-init layout.
set -euo pipefail
umask 077
[[ ($# == 6 || $# == 7) && $EUID != 0 ]] || { echo "Usage: $0 base.vmdk controller.deb controller.sig evaluation.pub console.hash dependency-dir [media-revision]" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
base=$(realpath "$1")
[[ $(sha256sum "$base" | cut -d' ' -f1) == 58357adcb7a98b2ecab476f4e48acc005ec56fbbfe47391d1a7d0c0b4c538a08 ]]
[[ $(dpkg-deb -f "$2" Package) == zentrust-controller && $(dpkg-deb -f "$2" Architecture) == amd64 ]]
version=$(dpkg-deb -f "$2" Version | cut -d- -f1)
[[ "$version" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]]
name=ZenTrust-$(dpkg-deb -f "$2" Version)
[[ "$name" =~ ^ZenTrust-[0-9]+[.][0-9]+[.][0-9]+-[0-9]+$ ]]
if [[ $# == 7 ]]; then
    [[ "$7" =~ ^[1-9][0-9]*$ ]] || exit 2
    name="$name-r$7"
fi
out=$PWD
[[ ! -e "$out/$name.ova" && ! -e "$out/$name.sha256" ]]
tmp=$(mktemp -d "$out/.ova.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cp -- "$2" "$tmp/controller.deb"
cp -- "$3" "$tmp/controller.sig"
cp -- "$4" "$tmp/evaluation.pub"
install -m 0600 "$5" "$tmp/console.hash"
printf '%s\n' 'DenyUsers setup' >"$tmp/console-deny.conf"
mkdir "$tmp/deps"
cp -- "$6"/*.deb "$tmp/deps/"
cp -- "$src"/{zt-setup,pairing.py,setup.html,profile.sh,cloud.cfg,console.conf,zt-directory.service,zt-directory.timer,template.ovf.in} "$tmp/"
cd "$tmp"
# Stamp the browser wizard from the same package revision as the OVF.
grep -q '@VERSION@' setup.html
sed -i "s/@VERSION@/${name#ZenTrust-}/g" setup.html
sha256sum controller.deb pairing.py setup.html deps/*.deb >SHA256SUMS
openssl pkeyutl -verify -rawin -pubin -inkey evaluation.pub -sigfile controller.sig -in controller.deb
qemu-img convert -f vmdk -O raw "$base" scratch.raw
img='scratch.raw?offset=1190133760'
d=/opt/zentrust
writefile(){
 echo "write $1 $2"
 echo "set_inode_field $2 uid 0"
 echo "set_inode_field $2 gid 0"
 echo "set_inode_field $2 mode $3"
}
{
echo "mkdir $d"
echo "mkdir /etc/systemd/system/getty@tty1.service.d"
echo "mkdir $d/deps"
for i in deps/*.deb;do
 [[ "$i" =~ ^deps/[a-zA-Z0-9_+.%~:-]+[.]deb$ ]] || exit 2
 writefile "$i" "$d/$i" 0100644
done
for i in controller.deb controller.sig evaluation.pub SHA256SUMS pairing.py setup.html;do writefile "$i" "$d/$i" 0100644;done
writefile console.hash "$d/console.hash" 0100600
writefile console-deny.conf /etc/ssh/sshd_config.d/00-zt-first-login.conf 0100644
writefile zt-setup /usr/local/sbin/zt-setup 0100755
writefile profile.sh /etc/profile.d/zentrust.sh 0100644
writefile console.conf /etc/systemd/system/getty@tty1.service.d/zen.conf 0100644
writefile cloud.cfg /etc/cloud/cloud.cfg.d/99-zen.cfg 0100644
for i in zt-directory.timer zt-directory.service;do writefile "$i" "/etc/systemd/system/$i" 0100644;done
} >ops
/usr/sbin/debugfs -w -f ops "$img" >result
while read -r action file path extra;do
 if [ "$action" = write ];then /usr/sbin/debugfs -R "cat $path" "$img" 2>/dev/null|cmp "$file" -;fi
done <ops
for f in /etc/zentrust /var/lib/zentrust /root/.ssh/authorized_keys /etc/ssh/ssh_host_ed25519_key /var/lib/cloud/instances; do
/usr/sbin/debugfs -R "stat $f" "$img" 2>&1 |grep -q 'not found'
done
truncate -s 40G scratch.raw
disk=$name-disk1.vmdk
qemu-img convert -f raw -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic scratch.raw "$disk"
qemu-img compare -f raw -F vmdk scratch.raw "$disk"
python3 - "${name#ZenTrust-}" "$disk" <<'PY'
from pathlib import Path
import sys,struct
version=sys.argv[1]
d=Path(sys.argv[2])
# Remove only trailing zero padding after the VMDK end marker for OVF Tool.
with d.open('r+b') as f:
 f.seek(56)
 gd=struct.unpack('<Q',f.read(8))[0]
 f.seek(gd*512)
 off=0
 for table in struct.unpack('<1280I',f.read(5120)):
  if table:
   f.seek(table*512)
   off=max(off,max(struct.unpack('<512I',f.read(2048))))
 f.seek(off*512)
 l,n=struct.unpack('<QI',f.read(12))
 end=((off*512+n+12+511)//512+1)*512
 assert d.stat().st_size-131072 < end <=d.stat().st_size
 f.seek(end); assert not any(f.read())
 f.truncate(end)

x=Path('template.ovf.in').read_text().replace('@VERSION@',version).replace('@SIZE@',str(d.stat().st_size))
Path(f'ZenTrust-{version}.ovf').write_text(x)
PY
qemu-img compare -f raw -F vmdk scratch.raw "$disk"
for i in "$name.ovf" "$disk"; do
    echo "SHA256($i)= $(sha256sum "$i" | cut -d' ' -f1)"
done >"$name.mf"
tar --format=ustar --owner=0 --group=0 -cf "$name.ova" "$name.ovf" "$name.mf" "$disk"
sha256sum "$name.ova" >"$name.sha256"
mv -- "$name.ova" "$name.sha256" "$out/"
