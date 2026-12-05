# Optional Velocity module

The Velocity module is independent of direct Paper and Fabric mixed login. Its JAR classifies a connecting Java name through Mojang's public profile API. A premium name is routed through Velocity's per-player online authentication; an offline name is routed through offline login. Lookup failure denies the connection. This module does not store passwords or make an automatic-login decision; the backend VoidAuth instance still does that.

## Tested integration

A real proxy-to-backend test passed with **Velocity 4.3.1** and `player-info-forwarding-mode = "modern"` in front of a Paper 26.3 backend (`identity-mode: PROXY`):

1. Direct connection to the backend is rejected (`This server requires you to connect with Velocity.`).
2. Registration through the proxy succeeds and persists the account.
3. Reconnect from a different IP requires the password and keeps the same UUID.
4. The database stores the identity as `JAVA_OFFLINE` bound to the forwarded UUID.
5. A premium name routed through the proxy receives the encryption challenge (online auth).

Evidence lives in `.verify/velocity-proxy/` (`results/summary.txt`, per-probe logs and `EVIDENCE.md`).

One real defect was found and fixed during that test: the Paper backend created two independent Mojang verifiers (admission and offline checks), causing duplicate `api.mojang.com` lookups that hit HTTP 429 during bursts. The backend now shares a single verifier, so the second lookup is a cache hit.

## Notes

- The Fabric `PROXY` path still has not been exercised against a real proxy; it requires FabricProxy-Lite, a nonempty modern-forwarding secret and `hackEarlySend=false`, and validates the forwarded profile UUID against Mojang before completing login.
- Do not put a backend in `PROXY` mode without the matching modern forwarding configuration and a test of direct-connection rejection.
