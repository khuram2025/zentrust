#!/usr/bin/env bash
# Starts a throwaway OpenLDAP server for the LDAP sync tests, with TLS from
# a CA made on the spot: StartTLS on one port, LDAPS on another. Needs the
# slapd and ldap-utils packages (sudo apt-get install slapd ldap-utils).
#
#   eval "$(lab/ldap/test-server.sh start /tmp/ztldap)"   # prints exports
#   cargo test -p zt-controller --test ldap
#   lab/ldap/test-server.sh stop /tmp/ztldap
set -euo pipefail
cmd=${1:?start or stop} dir=${2:?directory}
case $cmd in
stop)
  if [[ -f $dir/slapd.pid ]]; then
    kill "$(cat "$dir/slapd.pid")" 2>/dev/null || true
  fi
  exit 0
  ;;
start) ;;
*) echo "start or stop" >&2; exit 2 ;;
esac

slapd=$(command -v slapd || echo /usr/sbin/slapd)
[[ -x $slapd ]] || { echo "slapd not found; install slapd and ldap-utils" >&2; exit 1; }
rm -rf "$dir" && mkdir -p "$dir/db"
cd "$dir"
# a copy, so the distribution's AppArmor profile for /usr/sbin/slapd (which
# allows only its own paths) does not apply to this throwaway server
cp "$slapd" ./slapd
slapd=$dir/slapd
starttls_port=${ZT_LDAP_PORT:-13389}
ldaps_port=$((starttls_port + 1))

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=ZenTrust test LDAP CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
  -extfile ext.cnf -out server.crt 2>/dev/null
chmod 0644 server.key

cat > slapd.conf <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile $dir/slapd.pid
TLSCACertificateFile $dir/ca.crt
TLSCertificateFile $dir/server.crt
TLSCertificateKeyFile $dir/server.key
# binds and searches only over TLS
security simple_bind=128 ssf=128
database mdb
maxsize 10485760
suffix "dc=corp,dc=example"
rootdn "cn=admin,dc=corp,dc=example"
rootpw admin-secret
directory $dir/db
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact="cn=zentrust-sync,ou=service,dc=corp,dc=example" read by * none
CONF

cat > seed.ldif <<'LDIF'
dn: dc=corp,dc=example
objectClass: dcObject
objectClass: organization
o: Corp
dc: corp

dn: ou=service,dc=corp,dc=example
objectClass: organizationalUnit
ou: service

dn: ou=people,dc=corp,dc=example
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=corp,dc=example
objectClass: organizationalUnit
ou: groups

dn: cn=zentrust-sync,ou=service,dc=corp,dc=example
objectClass: person
objectClass: simpleSecurityObject
cn: zentrust-sync
sn: sync
userPassword: sync-secret

dn: uid=ann,ou=people,dc=corp,dc=example
objectClass: inetOrgPerson
uid: ann
cn: Ann Lee
sn: Lee
displayName: Ann Lee

dn: uid=bob,ou=people,dc=corp,dc=example
objectClass: inetOrgPerson
uid: bob
cn: Bob Stone
sn: Stone
displayName: Bob Stone

dn: uid=owner,ou=people,dc=corp,dc=example
objectClass: inetOrgPerson
uid: owner
cn: Not The Owner
sn: Owner
displayName: Not The Owner

dn: cn=Finance Team,ou=groups,dc=corp,dc=example
objectClass: groupOfNames
cn: Finance Team
member: uid=ann,ou=people,dc=corp,dc=example
member: uid=owner,ou=people,dc=corp,dc=example

dn: cn=Engineers,ou=groups,dc=corp,dc=example
objectClass: groupOfNames
cn: Engineers
member: uid=bob,ou=people,dc=corp,dc=example
LDIF

"$slapd" -T add -f slapd.conf -l seed.ldif >/dev/null
"$slapd" -f slapd.conf -h "ldap://127.0.0.1:$starttls_port/ ldaps://127.0.0.1:$ldaps_port/"
for _ in $(seq 50); do
  [[ -f slapd.pid ]] && break
  sleep 0.1
done
cat <<ENV
export ZT_TEST_LDAP_URL=ldaps://127.0.0.1:$ldaps_port
export ZT_TEST_LDAP_STARTTLS_URL=ldap://127.0.0.1:$starttls_port
export ZT_TEST_LDAP_CA=$dir/ca.crt
ENV
