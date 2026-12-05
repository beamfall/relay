## 1. Contract and measurement

- [x] 1.1 Record direct WebRTC as the first proof and the current Relay/TURN capability gap.
- [ ] 1.2 Write the cross-repository interactive allocation, privacy, and routing ADR.
- [ ] 1.3 Add a remote-play reference profile and p50/p95/p99/max reporting for each candidate path.
- [ ] 1.4 Gate a selected relay controller path at 90 ms p95 and 150 ms p99 with 1% loss and saturating media.
- [ ] 1.5 Exercise 0%, 1%, 3%, and 5% random and burst loss, reorder, duplication, and queue growth.

## 2. Isolation and safety evidence

- [ ] 2.1 Prove controller traffic cannot head-of-line block behind media on the selected candidate path.
- [ ] 2.2 Prove a media stall/reset does not block controller delivery and controller loss does not tear down media.
- [ ] 2.3 Verify transport loss is detected while Core's end-to-end watchdog releases held input within 250 ms.
- [ ] 2.4 Verify every fallback reports degraded/unavailable whenever its live probe misses the budget.

## 3. Admission and privacy

- [ ] 3.1 Test bounded allocation lifetime, permissions, consent freshness, packet rate, bandwidth, and memory.
- [ ] 3.2 Test that allocation authentication cannot amplify traffic, cross servers, replay, or bypass quotas.
- [ ] 3.3 Keep metrics and logs free of session, account, controller, game, media, and traffic-role labels.

## 4. Cross-repository prerequisites

- [ ] 4.1 Core/client/home define authenticated controller sequencing, freshness, replay, snapshot, and release-all semantics.
- [ ] 4.2 Core surfaces direct/relay route, transport, and probe results to `interactive.session` negotiation.
- [ ] 4.3 Select and implement a fallback only after the ADR and threat-model review land.
