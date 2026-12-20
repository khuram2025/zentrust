if [ "$(id -un)" = ztmaint ] && [ "$(tty)" = /dev/tty1 ]; then
    clear
    if [ ! -f /etc/zentrust/directory-enabled ]; then
        printf '\nZenTrust first start. Use your new maintenance password for sudo.\n'
        sudo /usr/local/sbin/zt-setup
    else
        printf '\nZenTrust   https://%s:9443   |   zt status   |   zt network show\n' "$(cat /etc/zentrust/directory-enabled)"
    fi
fi
