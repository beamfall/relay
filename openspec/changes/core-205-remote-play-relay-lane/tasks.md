## 1. Contract and measurement

- [x] 1.1 Record the byte-blind, separate-connection design and current transport limits.
- [ ] 1.2 Add a remote-play reference profile and p50/p95/p99/max reporting to the latency harness.
- [ ] 1.3 Gate QUIC controller RTT at 90 ms p95 and 150 ms p99 with 1% loss and saturating media.
- [ ] 1.4 Exercise 0%, 1%, 3%, and 5% random and burst loss, reorder, duplication, and queue growth.

## 2. Isolation and safety evidence

- [ ] 2.1 Prove controller and media use independent public connections and carrier streams.
- [ ] 2.2 Prove a media stall/reset does not block controller echo and a controller reset does not tear down media.
- [ ] 2.3 Verify carrier close/reset is propagated while Core's end-to-end watchdog releases held input within 250 ms.
- [ ] 2.4 Verify TLS/TCP is reported as degraded/unavailable whenever its live probe misses the budget.

## 3. Admission and privacy

- [ ] 3.1 Test that every remote-play connection consumes existing public/source/carrier/identity/memory limits.
- [ ] 3.2 Test that rate and fair-use accounting cannot be bypassed by opening controller connections.
- [ ] 3.3 Keep metrics and logs free of session, account, controller, game, media, and traffic-role labels.

## 4. Cross-repository prerequisites

- [ ] 4.1 Core/client/home define authenticated controller sequencing, freshness, replay, snapshot, and release-all semantics.
- [ ] 4.2 Core surfaces live carrier transport and probe results to `interactive.session` capability negotiation.
- [ ] 4.3 Write an ADR before adding public QUIC/WebTransport, a dedicated interactive carrier, or a dedicated hostname.
