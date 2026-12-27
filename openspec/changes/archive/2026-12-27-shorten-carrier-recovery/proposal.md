# Shorten carrier recovery after a relay restart

## Why

CORE-5223 measured up to 49 seconds before a new connection could get a TLS echo
when a relay stopped under load. A lost close leaves QUIC waiting for idle expiry.

## What changes

tunnel-client will request an eight-second QUIC idle timeout with two-second keepalives.
This trades more idle traffic for earlier detection of a silent peer. QUIC's
probe timeout and the next handshake can extend the observed recovery time.
A sustained outage can still end existing streams. Token lifetime, transport
selection and retry jitter remain in force.
