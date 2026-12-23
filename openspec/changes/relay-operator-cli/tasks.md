## 1. relayd

- [ ] 1.1 Servers file with per-home secrets and reload
- [ ] 1.2 Startup settings reported together
- [ ] 1.3 Refusal reasons in logs and metrics
- [ ] 1.4 Environment variables for the flag-only limits
- [ ] 1.5 Acknowledgement written before relayed streams
- [ ] 1.6 QUIC handshake limits and listener readiness
- [ ] 1.7 Carrier certificate expiry and key permission warnings
- [ ] 1.8 Compose stop grace period longer than the shutdown drain

## 2. Operator command

- [ ] 2.1 `setup` for systemd and Compose
- [ ] 2.2 `add-server`, `remove-server`, `list`, `renew-certificate`
- [ ] 2.3 `check`
- [ ] 2.4 Ship the command in the image

## 3. Proof and docs

- [ ] 3.1 End-to-end test from setup to relayed traffic
- [ ] 3.2 Quickstart, including when to use `tunnel-client`
