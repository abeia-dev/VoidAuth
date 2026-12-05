package dev.voidauth.bukkit;

import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.netty.channel.ChannelHelper;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.player.ClientVersion;
import com.github.retrooper.packetevents.protocol.player.User;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientEncryptionResponse;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientLoginStart;
import com.github.retrooper.packetevents.wrapper.login.server.WrapperLoginServerDisconnect;
import com.github.retrooper.packetevents.wrapper.login.server.WrapperLoginServerEncryptionRequest;
import dev.voidauth.core.VoidAuthLoginChallenge;
import dev.voidauth.core.VoidAuthProfileVerifier;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.handler.codec.MessageToByteEncoder;
import io.netty.handler.codec.MessageToMessageDecoder;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.BiPredicate;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import net.kyori.adventure.text.Component;

/** Per-connection Mojang proof for direct mixed login on an offline-mode Paper server. */
final class VoidAuthPremiumLoginListener extends PacketListenerAbstract {
    /** Fallback disconnect texts used until the localized message snapshot is installed. */
    private static final String MSG_PREMIUM_PROOF = "VoidAuth: this original account requires a valid Microsoft "
            + "session. Connect with your original account.";
    private static final String MSG_UNAVAILABLE = "VoidAuth: account verification is temporarily unavailable. "
            + "Please try again in a moment.";
    private static final String MSG_REJECTED = "VoidAuth: login rejected.";
    private static final String MSG_BUSY = "VoidAuth: another login is already in progress.";

    private record Pending(String name, UUID clientUuid, UUID mojangUuid, ClientVersion version,
            VoidAuthLoginChallenge challenge) { }
    private record Ticket(UUID mojangUuid, long expiresAt) { }

    private final Map<Object, Boolean> inflight = new ConcurrentHashMap<>();
    private final Map<Object, Pending> challenges = new ConcurrentHashMap<>();
    private final Map<String, Ticket> verified = new ConcurrentHashMap<>();
    private final Clock clock = Clock.systemUTC();
    private volatile VoidAuthProfileVerifier verifier;
    private volatile Executor workers;
    private volatile BiPredicate<String, String> impersonationAuthorized;
    private volatile VoidAuthMessages messages;

    void messages(VoidAuthMessages messages) { this.messages = messages; }

    /** Localized disconnect reason; falls back to the bundled English literal before the snapshot loads. */
    private String msg(String key, String fallback) {
        VoidAuthMessages snapshot = messages;
        return snapshot == null ? fallback : snapshot.get(key);
    }

    VoidAuthPremiumLoginListener() { super(PacketListenerPriority.LOWEST); }

    void start(VoidAuthProfileVerifier verifier, Executor workers,
            BiPredicate<String, String> impersonationAuthorized) {
        this.verifier = verifier;
        this.workers = workers;
        this.impersonationAuthorized = impersonationAuthorized;
    }

    void stop() {
        workers = null;
        verifier = null;
        impersonationAuthorized = null;
        inflight.clear();
        challenges.clear();
        verified.clear();
    }

    Optional<UUID> takeVerified(String name, String ip) {
        Ticket ticket = verified.remove(key(name, ip));
        return ticket != null && ticket.expiresAt() > clock.millis()
                ? Optional.of(ticket.mojangUuid()) : Optional.empty();
    }

    @Override public void onPacketReceive(PacketReceiveEvent event) {
        if (workers == null || verifier == null) return;
        if (event.getPacketType() == PacketType.Login.Client.LOGIN_START) begin(event);
        else if (event.getPacketType() == PacketType.Login.Client.ENCRYPTION_RESPONSE) finish(event);
    }

    private void begin(PacketReceiveEvent event) {
        var packet = new WrapperLoginClientLoginStart(event);
        String name = packet.getUsername();
        if (name == null || !name.matches("[A-Za-z0-9_]{3,16}")) return;
        User user = event.getUser();
        Object channel = user.getChannel();
        UUID clientUuid = packet.getPlayerUUID().orElse(null);
        ClientVersion version = user.getClientVersion();
        String address = ip(user);
        var authorized = impersonationAuthorized;
        if (address != null && authorized != null && authorized.test(name, address)) {
            // A one-time administrative ticket bypasses the Mojang proof only for this name/IP.
            event.setCancelled(true);
            resume(user, name, version, clientUuid);
            return;
        }
        event.setCancelled(true);
        if (inflight.putIfAbsent(channel, true) != null) {
            disconnect(user, msg("disconnect-login-in-progress", MSG_BUSY));
            return;
        }
        try {
            workers.execute(() -> {
                var currentVerifier = verifier;
                if (currentVerifier == null) {
                    disconnect(user, msg("disconnect-verification-temporarily-unavailable", MSG_UNAVAILABLE));
                    return;
                }
                VoidAuthProfileVerifier.Result result = currentVerifier.lookup(name);
                if (result == null || result.status() == null
                        || result.status() == VoidAuthProfileVerifier.Status.UNAVAILABLE) {
                    disconnect(user, msg("disconnect-verification-temporarily-unavailable", MSG_UNAVAILABLE));
                    return;
                }
                if (result.status() == VoidAuthProfileVerifier.Status.OFFLINE) {
                    inflight.remove(channel);
                    resume(user, name, version, clientUuid);
                } else if (result.status() == VoidAuthProfileVerifier.Status.PREMIUM
                        && result.uuid() != null && result.name() != null
                        && result.name().equalsIgnoreCase(name)) {
                    try {
                        var challenge = new VoidAuthLoginChallenge(clock);
                        challenges.put(channel, new Pending(name, clientUuid, result.uuid(), version, challenge));
                        user.sendPacket(new WrapperLoginServerEncryptionRequest(
                                "", challenge.publicKey(), challenge.verifyToken(), true));
                    } catch (GeneralSecurityException ex) {
                        disconnect(user, msg("disconnect-login-rejected", MSG_REJECTED));
                    }
                } else disconnect(user, result.status() == VoidAuthProfileVerifier.Status.PREMIUM
                        ? msg("disconnect-premium-proof", MSG_PREMIUM_PROOF)
                        : msg("disconnect-login-rejected", MSG_REJECTED));
            });
        } catch (RejectedExecutionException ex) {
            disconnect(user, msg("disconnect-login-rejected", MSG_REJECTED));
        }
    }

    private void finish(PacketReceiveEvent event) {
        User user = event.getUser();
        Object channel = user.getChannel();
        Pending pending = challenges.remove(channel);
        if (pending == null) return;
        event.setCancelled(true);
        var packet = new WrapperLoginClientEncryptionResponse(event);
        var token = packet.getEncryptedVerifyToken();
        if (token.isEmpty()) { disconnect(user, msg("disconnect-premium-proof", MSG_PREMIUM_PROOF)); return; }
        var opened = pending.challenge().openResponse(packet.getEncryptedSharedSecret(), token.get());
        if (opened.isEmpty()) { disconnect(user, msg("disconnect-premium-proof", MSG_PREMIUM_PROOF)); return; }
        try (var proof = opened.get()) {
            byte[] secret = proof.sharedSecret();
            try {
                installEncryption(channel, secret);
            } catch (GeneralSecurityException | RuntimeException ex) {
                disconnect(user, msg("disconnect-login-rejected", MSG_REJECTED));
                return;
            } finally { Arrays.fill(secret, (byte) 0); }
            String hash = proof.serverHash();
            try {
                workers.execute(() -> {
                    var currentVerifier = verifier;
                    if (currentVerifier == null) {
                        disconnect(user, msg("disconnect-verification-temporarily-unavailable", MSG_UNAVAILABLE));
                        return;
                    }
                    var result = currentVerifier.hasJoined(pending.name(), pending.mojangUuid(), hash);
                    if (result == null || result.status() == null
                            || result.status() == VoidAuthProfileVerifier.Status.UNAVAILABLE) {
                        disconnect(user, msg("disconnect-verification-temporarily-unavailable", MSG_UNAVAILABLE));
                        return;
                    }
                    if (result.status() != VoidAuthProfileVerifier.Status.VERIFIED
                            || !pending.mojangUuid().equals(result.uuid()) || result.name() == null
                            || !pending.name().equalsIgnoreCase(result.name())) {
                        disconnect(user, msg("disconnect-premium-proof", MSG_PREMIUM_PROOF));
                        return;
                    }
                    String ip = ip(user);
                    if (ip == null) { disconnect(user, msg("disconnect-login-rejected", MSG_REJECTED)); return; }
                    verified.put(key(pending.name(), ip), new Ticket(result.uuid(), clock.millis() + 30000));
                    inflight.remove(channel);
                    resume(user, pending.name(), pending.version(), pending.clientUuid());
                });
            } catch (RejectedExecutionException ex) {
                disconnect(user, msg("disconnect-login-rejected", MSG_REJECTED));
            }
        }
    }

    private static void resume(User user, String name, ClientVersion version, UUID clientUuid) {
        Object channel = user.getChannel();
        ((Channel) channel).eventLoop().execute(() -> {
            if (((Channel) channel).isActive())
                user.receivePacketSilently(new WrapperLoginClientLoginStart(version, name, null, clientUuid));
        });
    }

    private static void installEncryption(Object channel, byte[] secret) throws GeneralSecurityException {
        SecretKeySpec key = new SecretKeySpec(secret, "AES");
        IvParameterSpec iv = new IvParameterSpec(secret);
        Cipher decrypt = Cipher.getInstance("AES/CFB8/NoPadding");
        Cipher encrypt = Cipher.getInstance("AES/CFB8/NoPadding");
        decrypt.init(Cipher.DECRYPT_MODE, key, iv);
        encrypt.init(Cipher.ENCRYPT_MODE, key, iv);
        ChannelPipeline pipeline = (ChannelPipeline) ChannelHelper.getPipeline(channel);
        pipeline.addBefore("splitter", "decrypt", new Decrypt(decrypt));
        pipeline.addBefore("prepender", "encrypt", new Encrypt(encrypt));
    }

    private static String ip(User user) {
        InetSocketAddress address = user.getAddress();
        return address == null || address.getAddress() == null ? null : address.getAddress().getHostAddress();
    }

    private static String key(String name, String ip) {
        return name.toLowerCase(Locale.ROOT) + '@' + ip;
    }

    private void disconnect(User user, String reason) {
        Object channel = user.getChannel();
        inflight.remove(channel);
        challenges.remove(channel);
        Channel ch = (Channel) channel;
        Runnable task = () -> {
            if (ch.isActive()) {
                user.sendPacket(new WrapperLoginServerDisconnect(Component.text(reason)));
            }
            ch.close();
        };
        if (ch.eventLoop().inEventLoop()) task.run();
        else {
            try { ch.eventLoop().execute(task); }
            catch (RejectedExecutionException ex) { ch.close(); }
        }
    }

    private static final class Decrypt extends MessageToMessageDecoder<ByteBuf> {
        private final Cipher cipher;
        private Decrypt(Cipher cipher) { this.cipher = cipher; }
        @Override protected void decode(ChannelHandlerContext context, ByteBuf input, java.util.List<Object> output) {
            byte[] bytes = new byte[input.readableBytes()];
            input.readBytes(bytes);
            output.add(Unpooled.wrappedBuffer(cipher.update(bytes)));
        }
    }

    private static final class Encrypt extends MessageToByteEncoder<ByteBuf> {
        private final Cipher cipher;
        private Encrypt(Cipher cipher) { this.cipher = cipher; }
        @Override protected void encode(ChannelHandlerContext context, ByteBuf input, ByteBuf output) {
            byte[] bytes = new byte[input.readableBytes()];
            input.readBytes(bytes);
            output.writeBytes(cipher.update(bytes));
        }
    }
}
