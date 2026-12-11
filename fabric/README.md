# Fabric 26.4 adapter

The `NETWORK` mode (`PROXY` is an equivalent alias) is required when FabricProxy-Lite is loaded. It requires a nonempty modern-forwarding secret and `hackEarlySend=false`. It validates the forwarded profile (UUID compared against Mojang) before completing login. Configuration mismatch stops startup with an actionable error; it is never silently rewritten.

Fabric does not yet implement the Velocity-to-backend authentication bridge used to unlock transfers. Do not assume that NETWORK identity validation alone prevents an unauthenticated player from using a proxy transfer command.

## Tested integration

The **Paper backend** in `PROXY` mode was tested against a real Velocity 4.3.1 proxy with modern forwarding: direct backend access is rejected, offline registration and password login work through the proxy, the account UUID is preserved across reconnects, and premium names receive the encryption challenge. Evidence: `.verify/velocity-proxy/` (`results/summary.txt` and `EVIDENCE.md`).

Still untested against a real proxy: the **Fabric** `PROXY` path itself (the backend-side checks above ran on Paper). Until that test runs, do not enable `PROXY` on a Fabric backend without verifying direct-connection rejection yourself.

## Build

The build module pins Minecraft 26.4, Java 25, Fabric Loader 0.20.1, Fabric API 0.169.3+26.4.1 and Loom 1.19.6. It uses the non-remapping Loom plugin for unobfuscated Minecraft releases.

The mod ships the pre-join authentication dialog (registration/login before entering the world) and the pending-player guard via mixins, so it does not combine with another auth plugin on the same server.
