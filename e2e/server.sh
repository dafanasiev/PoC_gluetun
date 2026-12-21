#!/bin/sh
set -eu
umask 077
cd /tmp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 1 -subj /CN=fixture
for role in server client; do
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$role.key" -out "$role.csr" -subj "/CN=$role"
  printf 'keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%sAuth\n' "$role" > ext
  openssl x509 -req -in "$role.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -out "$role.crt" -days 1 -extfile ext
done
mkdir -p /profile/vpn /profile/bypass
cat >/profile/config.yaml <<'CFG'
listen: ":1080"
web: ":8080"
vpn: "gluetun:1080"
dns: "gluetun:53"
connect_timeout: 3s
udp_idle: 5s
udp_advertise: "172.29.248.20"
udp_first: 11000
udp_last: 11005
allow_anonymous: true
users:
  alice: secret
CFG
cat > /profile/client.ovpn <<CFG
client
dev tun
proto udp
remote 172.29.248.10 1194
nobind
remote-cert-tls server
<ca>
$(cat ca.crt)
</ca>
<cert>
$(cat client.crt)
</cert>
<key>
$(cat client.key)
</key>
CFG
dnsmasq --no-resolv --no-hosts --address=/tunnel.test/10.77.0.1 --address=/direct.test/172.29.248.10 --local=/test/
python3 /test/echo.py &
touch ready
exec openvpn --dev tun --topology subnet --server 10.77.0.0 255.255.255.0 --push 'redirect-gateway def1' --ca ca.crt --cert server.crt --key server.key --dh none --keepalive 5 30
