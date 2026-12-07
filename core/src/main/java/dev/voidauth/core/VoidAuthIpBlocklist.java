package dev.voidauth.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Immutable snapshot of the IP networks used to block VPN/datacenter addresses.
 *
 * <p>The snapshot only holds CIDR networks. Matching is done on the raw bytes of the address, so
 * IPv4 and IPv6 share the same code path and no name resolution ever happens (a hostname is never
 * accepted, only numeric literals).</p>
 *
 * <p>Private, loopback and link-local addresses are never blocked: a local proxy, a LAN player or
 * the machine that runs the server must always be able to connect.</p>
 */
public final class VoidAuthIpBlocklist {

    /** A single network: the masked network bytes plus the prefix length. */
    public static final class Network {
        private final byte[] network;
        private final int prefixLength;

        Network(byte[] network, int prefixLength) {
            this.network = network.clone();
            this.prefixLength = prefixLength;
        }

        /** Prefix length in bits (32 for IPv4, 128 for IPv6). */
        public int prefixLength() { return prefixLength; }

        /** True when this network belongs to the IPv6 family. */
        public boolean ipv6() { return network.length == 16; }

        /** True when the given raw address bytes belong to this network. */
        public boolean contains(byte[] address) {
            if (address == null || address.length != network.length) return false;
            int wholeBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int index = 0; index < wholeBytes; index++) {
                if (network[index] != address[index]) return false;
            }
            if (remainingBits == 0) return true;
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (network[wholeBytes] & mask) == (address[wholeBytes] & mask);
        }

        @Override public String toString() {
            return format(network) + "/" + prefixLength;
        }
    }

    private final List<Network> networks;

    private VoidAuthIpBlocklist(List<Network> networks) {
        this.networks = List.copyOf(networks);
    }

    /** A snapshot that never blocks anything. */
    public static VoidAuthIpBlocklist empty() {
        return new VoidAuthIpBlocklist(List.of());
    }

    /** Builds a snapshot from already parsed networks. */
    public static VoidAuthIpBlocklist of(List<Network> networks) {
        return new VoidAuthIpBlocklist(networks);
    }

    /** Number of networks held by this snapshot. */
    public int size() {
        return networks.size();
    }

    /** True when this snapshot holds no network at all. */
    public boolean isEmpty() {
        return networks.isEmpty();
    }

    /**
     * Parses the content of a blocklist file.
     *
     * <p>Accepted line formats are {@code IP}, {@code IP/prefix} and {@code IP/netmask}; lines may
     * hold several tokens separated by spaces, commas or semicolons (for example
     * {@code "1.2.3.4 example.com"}), which is how hosts-style files look. Comments start with
     * {@code #} and lines starting with {@code //} are ignored. A token may carry a URL scheme
     * ({@code http://1.2.3.4:8080}) or a port ({@code 1.2.3.4:8080}); invalid tokens are skipped
     * without failing the whole list.</p>
     *
     * @param content raw text of the list
     * @return the parsed networks, never null
     */
    public static List<Network> parse(String content) {
        List<Network> parsed = new ArrayList<>();
        if (content == null || content.isEmpty()) return parsed;
        for (String rawLine : content.split("\\R")) {
            String line = rawLine;
            int comment = line.indexOf('#');
            if (comment >= 0) line = line.substring(0, comment);
            if (line.trim().startsWith("//")) continue;
            for (String token : line.split("[\\s,;]+")) {
                parseToken(token).ifPresent(parsed::add);
            }
        }
        return parsed;
    }

    /**
     * True when the given address must be blocked by this snapshot.
     *
     * <p>Private, loopback and link-local addresses are never blocked, and an address that cannot
     * be parsed is never blocked.</p>
     */
    public boolean blocks(String address) {
        if (isExempt(address)) return false;
        Optional<byte[]> parsed = parseAddress(address);
        if (parsed.isEmpty()) return false;
        byte[] bytes = normalize(parsed.get());
        for (Network network : networks) {
            if (network.contains(bytes)) return true;
        }
        return false;
    }

    /**
     * True when the address belongs to a private, loopback or link-local range and therefore must
     * never be blocked.
     */
    public static boolean isExempt(String address) {
        Optional<byte[]> parsed = parseAddress(address);
        if (parsed.isEmpty()) return true;
        byte[] bytes = normalize(parsed.get());
        if (bytes.length == 4) {
            int first = bytes[0] & 0xFF;
            int second = bytes[1] & 0xFF;
            if (first == 10) return true;                            // 10.0.0.0/8
            if (first == 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12
            if (first == 192 && second == 168) return true;           // 192.168.0.0/16
            if (first == 127) return true;                            // 127.0.0.0/8
            if (first == 169 && second == 254) return true;           // 169.254.0.0/16
            if (first == 0) return true;                              // 0.0.0.0/8
            return false;
        }
        if (isAllZero(bytes, 0, 15) && (bytes[15] & 0xFF) == 1) return true; // ::1
        if ((bytes[0] & 0xFE) == 0xFC) return true;                  // fc00::/7 unique local
        if ((bytes[0] & 0xFF) == 0xFE && (bytes[1] & 0xC0) == 0x80) return true; // fe80::/10
        return isAllZero(bytes, 0, 16);                              // ::
    }

    /** Parses a numeric IPv4 or IPv6 literal; hostnames are rejected. */
    public static Optional<byte[]> parseAddress(String literal) {
        if (literal == null) return Optional.empty();
        String value = literal.trim();
        if (value.isEmpty() || value.length() > 64) return Optional.empty();
        if (value.indexOf(':') >= 0) return parseIpv6(value);
        return parseIpv4(value);
    }

    /** Parses a single {@code IP}, {@code IP/prefix} or {@code IP/netmask} token. */
    public static Optional<Network> parseToken(String token) {
        if (token == null) return Optional.empty();
        String value = token.trim();
        if (value.isEmpty()) return Optional.empty();
        int scheme = value.indexOf("://");
        if (scheme > 0) value = value.substring(scheme + 3);
        String addressPart = value;
        Integer prefix = null;
        int slash = value.indexOf('/');
        if (slash >= 0) {
            addressPart = value.substring(0, slash);
            prefix = parsePrefix(value.substring(slash + 1));
            if (prefix == null) return Optional.empty();
        }
        addressPart = stripPort(addressPart);
        Optional<byte[]> parsed = parseAddress(addressPart);
        if (parsed.isEmpty()) return Optional.empty();
        byte[] address = normalize(parsed.get());
        int maximum = address.length * 8;
        int length = prefix == null ? maximum : prefix;
        if (length < 0 || length > maximum) return Optional.empty();
        byte[] network = address.clone();
        mask(network, length);
        return Optional.<Network>of(new Network(network, length));
    }

    private static Integer parsePrefix(String suffix) {
        String value = suffix.trim();
        if (value.isEmpty() || value.length() > 32) return null;
        if (value.chars().allMatch(Character::isDigit)) {
            try {
                return Integer.valueOf(value);
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        Optional<byte[]> mask = parseIpv4(value);
        if (mask.isEmpty()) return null;
        byte[] bytes = mask.get();
        int prefix = 0;
        boolean seenZero = false;
        for (byte raw : bytes) {
            int current = raw & 0xFF;
            for (int bit = 7; bit >= 0; bit--) {
                int bitValue = (current >> bit) & 1;
                if (bitValue == 1) {
                    if (seenZero) return null;
                    prefix++;
                } else {
                    seenZero = true;
                }
            }
        }
        return prefix;
    }

    private static String stripPort(String value) {
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            return end > 0 ? value.substring(1, end) : value;
        }
        int colon = value.indexOf(':');
        if (colon > 0 && value.indexOf(':', colon + 1) < 0) {
            String port = value.substring(colon + 1);
            if (!port.isEmpty() && port.length() <= 5 && port.chars().allMatch(Character::isDigit)) {
                return value.substring(0, colon);
            }
        }
        return value;
    }

    private static void mask(byte[] address, int prefixLength) {
        int wholeBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        if (remainingBits != 0 && wholeBytes < address.length) {
            address[wholeBytes] = (byte) (address[wholeBytes] & ((0xFF << (8 - remainingBits)) & 0xFF));
            wholeBytes++;
        }
        for (int index = wholeBytes; index < address.length; index++) address[index] = 0;
    }

    /** Converts an IPv4-mapped IPv6 literal into its IPv4 form. */
    private static byte[] normalize(byte[] address) {
        if (address.length != 16) return address;
        for (int index = 0; index < 10; index++) {
            if (address[index] != 0) return address;
        }
        if ((address[10] & 0xFF) == 0xFF && (address[11] & 0xFF) == 0xFF) {
            return Arrays.copyOfRange(address, 12, 16);
        }
        return address;
    }

    private static boolean isAllZero(byte[] bytes, int from, int to) {
        for (int index = from; index < to; index++) {
            if (bytes[index] != 0) return false;
        }
        return true;
    }

    private static Optional<byte[]> parseIpv4(String value) {
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) return Optional.empty();
        byte[] address = new byte[4];
        for (int index = 0; index < 4; index++) {
            String part = parts[index];
            if (part.isEmpty() || part.length() > 3 || !part.chars().allMatch(Character::isDigit)) {
                return Optional.empty();
            }
            int number = Integer.parseInt(part);
            if (number > 255) return Optional.empty();
            address[index] = (byte) number;
        }
        return Optional.of(address);
    }

    private static Optional<byte[]> parseIpv6(String value) {
        if (value.contains("%")) return Optional.empty();
        String[] halves = value.split("::", -1);
        if (halves.length > 2) return Optional.empty();
        List<Integer> head = new ArrayList<>();
        List<Integer> tail = new ArrayList<>();
        if (halves.length == 2) {
            Optional<List<Integer>> parsedHead = parseIpv6Groups(halves[0]);
            Optional<List<Integer>> parsedTail = parseIpv6Groups(halves[1]);
            if (parsedHead.isEmpty() || parsedTail.isEmpty()) return Optional.empty();
            head = parsedHead.get();
            tail = parsedTail.get();
        } else {
            Optional<List<Integer>> parsed = parseIpv6Groups(halves[0]);
            if (parsed.isEmpty()) return Optional.empty();
            head = parsed.get();
        }
        int total = head.size() + tail.size();
        if (halves.length == 2) {
            if (total > 7) return Optional.empty();
        } else if (total != 8) {
            return Optional.empty();
        }
        int[] groups = new int[8];
        for (int index = 0; index < head.size(); index++) groups[index] = head.get(index);
        for (int index = 0; index < tail.size(); index++) groups[8 - tail.size() + index] = tail.get(index);
        byte[] address = new byte[16];
        for (int index = 0; index < 8; index++) {
            address[index * 2] = (byte) (groups[index] >> 8);
            address[index * 2 + 1] = (byte) (groups[index] & 0xFF);
        }
        return Optional.of(address);
    }

    private static Optional<List<Integer>> parseIpv6Groups(String part) {
        List<Integer> groups = new ArrayList<>();
        if (part.isEmpty()) return Optional.of(groups);
        String[] pieces = part.split(":", -1);
        for (int index = 0; index < pieces.length; index++) {
            String piece = pieces[index];
            if (piece.isEmpty()) return Optional.empty();
            if (piece.indexOf('.') >= 0) {
                if (index != pieces.length - 1) return Optional.empty();
                Optional<byte[]> embedded = parseIpv4(piece);
                if (embedded.isEmpty()) return Optional.empty();
                byte[] bytes = embedded.get();
                groups.add(((bytes[0] & 0xFF) << 8) | (bytes[1] & 0xFF));
                groups.add(((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF));
                continue;
            }
            if (piece.length() > 4) return Optional.empty();
            int number = 0;
            for (int position = 0; position < piece.length(); position++) {
                int digit = Character.digit(piece.charAt(position), 16);
                if (digit < 0) return Optional.empty();
                number = (number << 4) | digit;
            }
            groups.add(number);
        }
        return Optional.of(groups);
    }

    private static String format(byte[] address) {
        if (address.length == 4) {
            return (address[0] & 0xFF) + "." + (address[1] & 0xFF) + "."
                    + (address[2] & 0xFF) + "." + (address[3] & 0xFF);
        }
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < 8; index++) {
            if (index > 0) builder.append(':');
            builder.append(Integer.toHexString(((address[index * 2] & 0xFF) << 8) | (address[index * 2 + 1] & 0xFF)));
        }
        return builder.toString();
    }
}
