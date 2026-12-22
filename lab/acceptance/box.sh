#!/bin/bash
# A throwaway copy of this Linux system with its own systemd, network, processes
# and mounts, for tests that change the firewall or restart the machine:
#
#   sudo lab/acceptance/box.sh up | run CMD... | reboot | down
#
# The copy is an overlay in $BOX. Nothing outside it is written.
B=${BOX:-/var/tmp/zt-box}
pid() { cat $B/pid 2>/dev/null; }
boot() {
  mount | grep -q " $B/m " || mount -t overlay overlay -o lowerdir=/,upperdir=$B/u,workdir=$B/w $B/m
  setsid unshare --mount --pid --net --ipc --uts --cgroup --fork --propagation private bash -c "
    hostname zt-box; mount --bind $B/m $B/m; cd $B/m
    mount -t proc proc proc; mount -t sysfs sys sys; mount -t cgroup2 cg sys/fs/cgroup
    mount -t tmpfs dev dev -o mode=755; for n in null zero full random urandom tty; do touch dev/\$n; mount --bind /dev/\$n dev/\$n; done
    mkdir -p dev/pts dev/shm; mount -t devpts pts dev/pts -o newinstance,ptmxmode=0666; ln -s pts/ptmx dev/ptmx; ln -s /proc/self/fd dev/fd
    mount -t tmpfs run run -o mode=755; mount -t tmpfs tmp tmp
    pivot_root . mnt; umount -l /mnt
    exec env -i container=unshare PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/lib/systemd/systemd --unit=box.target </dev/null >/box.log 2>&1" </dev/null >/dev/null 2>&1 &
  for i in $(seq 50); do
    p=$(pgrep -f '^/usr/lib/systemd/systemd --unit=box.target' | tail -1)
    [ -n "$p" ] && nsenter -t $p -m -p -n -i -u -C systemctl is-active -q box.target 2>/dev/null && { echo $p >$B/pid; return 0; }
    sleep .2
  done; echo "did not boot"; tail -20 $B/u/box.log; return 1
}
stop() { [ -n "$(pid)" ] && kill -9 $(pid) 2>/dev/null; rm -f $B/pid; sleep .5; }
case $1 in
  up) mkdir -p $B/{u,w,m}; mkdir -p $B/u/etc/systemd/system
      printf '[Unit]\nDescription=box\nRequires=basic.target\nAfter=basic.target\nAllowIsolate=yes\n' >$B/u/etc/systemd/system/box.target; 
      : >$B/u/etc/fstab; for m in systemd-remount-fs multipathd-queueing multipathd apparmor dracut-shutdown systemd-pcrphase systemd-pcrphase-sysinit systemd-udevd systemd-udev-trigger systemd-udev-settle systemd-binfmt lvm2-monitor systemd-networkd auditd nftables; do ln -sf /dev/null $B/u/etc/systemd/system/$m.service; done
      ln -sf /dev/null $B/u/etc/systemd/system/multipathd.socket; rm -f $B/u/etc/systemd/system/nftables.service; boot;;
  run) shift; exec nsenter -t $(pid) -m -p -n -i -u -C "$@";;
  reboot) stop; boot;;
  down) stop; umount -l $B/m; rm -rf $B;;
esac
