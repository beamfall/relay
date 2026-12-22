# Optional relay registration

Build the standalone installer on Linux or macOS with `go build -o relay-install ./cmd/relay-install`. Use the standard [self-hosted deployment](operator-self-hosted-relay.md) for the relay binary, carrier TLS, HMAC authentication and firewall rules. This optional tool does not change those settings, restart the daemon or publish DNS.

Use a dedicated unprivileged operator and an operator-owned absolute 0700 directory on a trusted, executable filesystem. Keep it separate from the daemon state. The installer stages a temporary executable in that directory. Do not run it with sudo.

Obtain the optional companion executable and its raw 64-byte Ed25519 signature from your trusted distributor. Pin the raw public key and exact release SHA-256 in hex through an independently authenticated channel. Never trust pins supplied by a browser link or discovered beside the executable. Configure the approved HTTPS gateway origin independently. Never use the home server address here.

Run these Bash commands on the relay host with the verified values set. The first command creates a new state directory. Reuse the same directory for later steps.

```bash
state="$HOME/beamfall-connect-state"
mkdir -m 700 "$state"
install_flags=(-agent ./beamfall-connect -signature ./beamfall-connect.sig
  -signer "$RELEASE_PUBLIC_KEY" -sha256 "$RELEASE_SHA256"
  -state "$state" -gateway "$GATEWAY_ORIGIN")
./relay-install "${install_flags[@]}" register
```

The agent opens an operator pairing flow using https://www.beamfall.com. Verify the action, account and relay fingerprint before approving locally. Initiate binding at the home server and run the following command on the relay. Enter the one-use confirmation secret only at the prompt and compare the machine identities at both ends.

```bash
./relay-install "${install_flags[@]}" confirm
```

Independently verify that the assigned DNS name belongs to the approved zone and resolves only to the designated public relay ingress. Verify this against operator-controlled DNS and the assigned route. The installer checks agreement with the agent's 40-character lowercase hex label. It cannot verify DNS ownership, certificate issuance or network reachability. Do not proceed on a mismatch.

```bash
./relay-install "${install_flags[@]}" -approved-host "$VERIFIED_FQDN" route
```

Inspect `$state/relayd-host.env`. The installer refuses to overwrite it. For a fresh installation copy its single RELAYD_HOSTNAMES assignment into /etc/beamfall-relay/relayd.env for systemd or into the Compose .env file. For an existing deployment preserve all authorized hostnames and append the approved name to the comma-separated list. Reconcile retired names before every restart. Apply changes during a maintenance window and verify the home server's end-to-end TLS certificate through the public route before connecting clients. Keep the client TLS key at home.
