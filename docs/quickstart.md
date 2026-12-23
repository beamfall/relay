# Relay quickstart

This sets up your own relay on a small Linux server (a VPS) and connects a home server to it.
Visitors reach the relay, and it passes their encrypted traffic to your home over a connection the
home opened. The relay cannot read the traffic, and your home needs no open ports.

You need:

- a Linux server with a public IP address, and root access to it;
- a domain name you control, with one hostname per home, such as `home.example.com`;
- ports **443/tcp**, **9443/tcp** and **9443/udp** open to the internet, in the server's firewall
  and in your provider's.

There is no published release yet, so these steps build from source with the Go version in
`go.mod`, or with Docker.

## 1. Set up the relay

Choose one. In both, `--address` is the hostname or IP address your home server will use to reach
the relay.

### With systemd

```sh
git clone https://github.com/beamfall/relay.git && cd relay
CGO_ENABLED=0 go build -trimpath -o build/ ./cmd/relayd ./cmd/beamfall-relay
sudo install -m 0755 build/relayd build/beamfall-relay /usr/local/bin/
sudo beamfall-relay setup --address relay.example.com
```

This starts `relayd` and starts it again after a reboot. Its files are in `/etc/beamfall-relay`.

If `sudo` answers `command not found`, use the full path: `sudo /usr/local/bin/beamfall-relay`.

### With Docker Compose

```sh
git clone https://github.com/beamfall/relay.git && cd relay
docker build -t beamfall-relay:local .
sudo mkdir -p /opt/beamfall-relay
sudo docker run --rm --user 0 -v /opt/beamfall-relay:/etc/beamfall-relay \
  --entrypoint /usr/local/bin/beamfall-relay beamfall-relay:local \
  setup --layout compose --image beamfall-relay:local --address relay.example.com
cd /opt/beamfall-relay && sudo docker compose up -d
```

Below, replace `sudo beamfall-relay` with `sudo docker compose run --rm admin`, run from
`/opt/beamfall-relay`.

## 2. Register your home server

```sh
sudo beamfall-relay add-server home.example.com
```

The command prints where it wrote the **connection file**. The file holds the relay's address, its
CA and a secret only this home has. Anyone who has it can connect as this home, so move it over a
private channel and keep it at mode `0600`. Only root can read it on the relay, so from the home
server run:

```sh
umask 077
ssh you@relay.example.com sudo cat /etc/beamfall-relay/operator/connections/home.example.com.json > home.example.com.json
```

With Compose, the file is under `/opt/beamfall-relay/operator/connections/`. If `sudo` on the relay
asks for a password, that command fails. Run the `sudo cat` part in a normal SSH session instead, and
paste the output into a new file with mode `0600`.

In DNS, point `home.example.com` at the relay's public IP address. With Cloudflare, use "DNS only":
its proxy would end the encrypted connection.

## 3. Connect the home server

### Beamfall

Beamfall Core has its own relay client, so you need nothing else on the home server. Run
`beamfall relay --help` there. If your version has that command, stop Beamfall, then run this as the
user it runs as, with its data directory, and start it again:

```sh
beamfall relay connect --data-dir /path/to/beamfall/data - < home.example.com.json
```

It signs in to the relay before it saves anything.

If your version does not have the command, take the values from the connection file yourself. With
`jq`, as the user Beamfall runs as:

```sh
umask 077
DATA=/path/to/beamfall/data
mkdir -p "$DATA/secrets"
jq -j .secret home.example.com.json > "$DATA/secrets/relay-token"
jq -r .ca home.example.com.json > "$DATA/relay-ca.crt"
```

Then set these for Beamfall (in `/etc/beamfall.env` for a native Linux install) and restart it:

```sh
BEAMFALL_RELAY_ENDPOINT=relay.example.com:9443
BEAMFALL_RELAY_PUBLIC_HOST=home.example.com
BEAMFALL_RELAY_CA=/path/to/beamfall/data/relay-ca.crt
```

Beamfall apps paired at home trust the server's own identity through the relay. Web browsers, Cast
devices and some playback in the Android app also need a publicly trusted certificate for
`home.example.com`, issued for the server's existing key and set with
`BEAMFALL_RELAY_TLS_BUNDLE`.

### Any other HTTPS server

Run `tunnel-client` next to it. The server must handle TLS itself, with a certificate for
`home.example.com`:

```sh
tunnel-client --connection-file home.example.com.json --backend-addr 127.0.0.1:443
```

Do not run `tunnel-client` for a Beamfall server that already uses its own relay client: both would
connect as the same home.

## 4. Check it

On the relay:

```sh
sudo beamfall-relay check
```

It reports each problem with a fix, and exits non-zero if the relay cannot serve homes. It cannot
see firewalls in front of the server, so also open `https://home.example.com` from another network,
such as a phone with Wi-Fi off.

## Later

| Task | Command |
| --- | --- |
| Show registered homes | `beamfall-relay list` |
| Replace a home's secret, for example after a leak | `beamfall-relay add-server home.example.com --replace` |
| Remove a home | `beamfall-relay remove-server home.example.com` |
| Renew the relay's certificate (`check` warns before it expires) | `beamfall-relay renew-certificate` |

Back up the `operator` directory in the installation: it holds the CA key. Without it you must set
the relay up again and give every home a new connection file.

Several people's homes can share one relay, because each has its own secret. Before you offer that,
set traffic limits and a stream limit for each home: see
[Hosted / multi-tenant deployments](operator-self-hosted-relay.md#hosted--multi-tenant-deployments).
