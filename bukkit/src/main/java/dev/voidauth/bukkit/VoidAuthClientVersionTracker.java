package dev.voidauth.bukkit;

import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.player.ClientVersion;
import com.github.retrooper.packetevents.wrapper.handshaking.client.WrapperHandshakingClientHandshake;
import java.net.SocketAddress;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Records each connection's handshake protocol version so the pre-join form is only offered to
 * clients that can render Paper dialogs (1.21.6 and newer). Older clients fall back to chat
 * authentication for that connection only; when the configured mode is form, the next reconnect
 * shows the form again as usual. An unknown version keeps the form (the previous behavior), and
 * a malformed handshake is ignored entirely.
 */
final class VoidAuthClientVersionTracker extends PacketListenerAbstract {
    /** First client version that understands Paper dialogs. */
    private static final int DIALOG_PROTOCOL = ClientVersion.V_1_21_6.getProtocolVersion();
    private static final int MAX_ENTRIES = 4096;

    private final Map<SocketAddress, Integer> versions = new ConcurrentHashMap<>();

    VoidAuthClientVersionTracker() {
        super(PacketListenerPriority.MONITOR);
    }

    @Override public void onPacketReceive(PacketReceiveEvent event) {
        if (event.getPacketType() != PacketType.Handshaking.Client.HANDSHAKE) return;
        try {
            int protocol = new WrapperHandshakingClientHandshake(event).getProtocolVersion();
            SocketAddress address = event.getSocketAddress();
            if (address == null) return;
            if (versions.size() >= MAX_ENTRIES) versions.clear();
            versions.put(address, protocol);
        } catch (Exception ignored) {
            // Malformed handshake: leave the version unknown, the form stays enabled.
        }
    }

    /** True when the connection is known to support dialogs; an unknown version also returns true. */
    boolean supportsDialogs(SocketAddress address, Integer translatedClientProtocol) {
        Integer protocol = translatedClientProtocol != null
                ? translatedClientProtocol : address == null ? null : versions.get(address);
        return protocol == null || protocol >= DIALOG_PROTOCOL;
    }
}
