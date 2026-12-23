## 1. relayd

- [x] 1.1 Servers file with per-home secrets and reload
- [x] 1.2 Startup settings reported together
- [x] 1.3 Refusal reasons in logs and metrics
- [x] 1.4 Environment variables for the flag-only limits
- [x] 1.5 Acknowledgement written before relayed streams
- [x] 1.6 QUIC handshake limits and listener readiness
- [x] 1.7 Carrier certificate expiry and key permission warnings
- [x] 1.8 Compose stop grace period longer than the shutdown drain
- [x] 1.9 Open carriers end when their secret is replaced or removed
- [x] 1.10 Carrier refusal logs sampled by reason

## 2. Operator command

- [x] 2.1 `setup` for systemd and Compose
- [x] 2.2 `add-server`, `remove-server`, `list`, `renew-certificate`
- [x] 2.3 `check`
- [x] 2.4 Ship the command in the image

## 3. Proof and docs

- [x] 3.1 End-to-end test from setup to relayed traffic
- [x] 3.2 Quickstart, including when to use `tunnel-client`
