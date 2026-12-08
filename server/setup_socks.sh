#!/bin/bash
# A SOCKS5 entry with logins on a VPS, so that Claude Proxy can send ChatGPT out from the server's
# address (YOUR_VPS_IP) whatever VPN the PC is on:  PC -> any VPN -> this entry -> ChatGPT.
#
# Adds ONE new service, xray-socks-in, with its own config. Does not touch or restart other services.
# Refuses to run twice (never overwrites the config, so the passwords stay the same).
#
# Run from the PC:   ssh root@YOUR_VPS_IP 'bash -s' < setup_socks.sh
# Undo:              systemctl disable --now xray-socks-in; rm /etc/xray-socks-in.json /etc/systemd/system/xray-socks-in.service
# The logins:        jq -r '.inbounds[0].settings.accounts[] | "\(.user) \(.pass)"' /etc/xray-socks-in.json
set -e
CFG=/etc/xray-socks-in.json
PORT="${PORT:-1080}"
XRAY="${XRAY:-/usr/local/bin/xray}"         # path to the xray binary on the server
USERS="${USERS:-user1 user2}"               # one login per recipient: any of them can be removed later

if ss -tlnH | grep -q ":$PORT "; then echo "port $PORT is busy"; exit 1; fi
if [ -f "$CFG" ]; then echo "$CFG already exists - not overwriting"; exit 1; fi
umask 077
ACCOUNTS='[]'
for u in $USERS; do
  ACCOUNTS=$(jq -c --arg u "$u" --arg p "$(openssl rand -hex 14)" '. + [{user: $u, pass: $p}]' <<<"$ACCOUNTS")
done
# Private addresses are closed: a login must not open the server's own local services
# (internal admin panels, private networks, 127.0.0.1) to whoever has it.
jq -n --argjson accounts "$ACCOUNTS" --argjson port $PORT '{
  log: {loglevel: "warning"},
  inbounds: [{tag: "socks-in", listen: "0.0.0.0", port: $port, protocol: "socks",
    settings: {auth: "password", udp: false, accounts: $accounts}}],
  outbounds: [{tag: "direct", protocol: "freedom", settings: {domainStrategy: "UseIPv4"}},
              {tag: "block", protocol: "blackhole"}],
  routing: {domainStrategy: "IPIfNonMatch", rules: [
    {type: "field", domain: ["full:localhost"], outboundTag: "block"},
    {type: "field", ip: ["geoip:private"], outboundTag: "block"}]}
}' > "$CFG"
chmod 600 "$CFG"
"$XRAY" run -test -c "$CFG" 2>&1 | tail -1

cat > /etc/systemd/system/xray-socks-in.service <<UNIT
[Unit]
Description=Xray SOCKS5 entry with logins: a fixed exit address for Claude Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$XRAY -c $CFG
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now xray-socks-in.service 2>&1 | tail -1
sleep 2
echo "service: $(systemctl is-active xray-socks-in.service), listening: $(ss -tlnH | grep -c ":$PORT ")"

# self-test from the server: a right login gets out, a wrong password and a private address do not
U=$(jq -r '.inbounds[0].settings.accounts[0].user' "$CFG"); P=$(jq -r '.inbounds[0].settings.accounts[0].pass' "$CFG")
echo "right login:     $(curl -s -m 15 -x "socks5h://$U:$P@127.0.0.1:$PORT" https://chatgpt.com/cdn-cgi/trace | grep -E '^(ip|loc)=' | tr '\n' ' ')"
echo "wrong password:  curl exit $(curl -s -m 10 -o /dev/null -x "socks5h://$U:wrong@127.0.0.1:$PORT" https://chatgpt.com/; echo $?) (must not be 0)"
echo "private address: curl exit $(curl -s -m 10 -o /dev/null -x "socks5h://$U:$P@127.0.0.1:$PORT" http://127.0.0.1:80/; echo $?) (must not be 0)"
