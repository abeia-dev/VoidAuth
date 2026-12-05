package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable snapshot of the anti-abuse settings.
 *
 * <p>The snapshot is read from the {@code anti-abuso} section of {@code config.yml} and never
 * changes after it is published: a failed reload keeps the previous snapshot active, so the
 * checks always run against a consistent set of values.</p>
 *
 * <p>Supported keys (the English aliases are accepted as well):</p>
 * <ul>
 *   <li>{@code anti-abuso.contas-por-ip} — maximum number of accounts per address (0 disables)</li>
 *   <li>{@code anti-abuso.comportamento} — {@code BLOQUEAR} or {@code SOMENTE_AVISO}</li>
 *   <li>{@code anti-abuso.vpn.habilitado} — enables the VPN/datacenter blocklist</li>
 *   <li>{@code anti-abuso.vpn.comportamento} — {@code BLOQUEAR} or {@code SOMENTE_AVISO}</li>
 *   <li>{@code anti-abuso.vpn.listas} — HTTPS list addresses</li>
 *   <li>{@code anti-abuso.vpn.arquivo-local} — optional local list file</li>
 *   <li>{@code anti-abuso.vpn.atualizar-minutos} — refresh interval of the lists</li>
 *   <li>{@code anti-abuso.anti-bot.contas-novas-por-ip} — new accounts per address in the window</li>
 *   <li>{@code anti-abuso.anti-bot.janela-segundos} — length of that window</li>
 *   <li>{@code anti-abuso.anti-bot.comportamento} — {@code BLOQUEAR} or {@code SOMENTE_AVISO}</li>
 * </ul>
 */
public record VoidAuthAntiAbuseConfig(int accountsPerIp, Policy accountPolicy, boolean vpnEnabled,
        Policy vpnPolicy, List<String> vpnLists, String vpnLocalFile, int vpnRefreshMinutes,
        int burstAccounts, int burstWindowSeconds, Policy burstPolicy) {

    /** What happens when a check trips. */
    public enum Policy {
        /** The connection is refused. */
        BLOQUEAR,
        /** The connection is allowed but the console shows a warning. */
        SOMENTE_AVISO;

        static Policy parse(String value, String path) throws IOException {
            String normalized = value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
            return switch (normalized) {
                case "BLOQUEAR", "BLOCK", "BLOQUEIO" -> BLOQUEAR;
                case "SOMENTE_AVISO", "AVISAR", "WARN", "WARNING", "ONLY_WARN", "AVISO" -> SOMENTE_AVISO;
                default -> throw new IOException(path + " must be BLOQUEAR or SOMENTE_AVISO");
            };
        }
    }

    public static final int DEFAULT_ACCOUNTS_PER_IP = 5;
    public static final int MAX_ACCOUNTS_PER_IP = 1000;
    public static final int MIN_REFRESH_MINUTES = 30;
    public static final int MAX_REFRESH_MINUTES = 10080;
    public static final int DEFAULT_BURST_ACCOUNTS = 3;
    public static final int MAX_BURST_ACCOUNTS = 100;
    public static final int DEFAULT_BURST_WINDOW_SECONDS = 60;
    public static final int MIN_BURST_WINDOW_SECONDS = 10;
    public static final int MAX_BURST_WINDOW_SECONDS = 3600;

    /** Public lists verified to be reachable; every entry is a plain-text CIDR list. */
    public static final List<String> DEFAULT_VPN_LISTS = List.of(
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
            "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
            "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt");

    private static final ObjectMapper MAPPER = new ObjectMapper(new YAMLFactory());

    public VoidAuthAntiAbuseConfig {
        if (accountsPerIp < 0 || accountsPerIp > MAX_ACCOUNTS_PER_IP) {
            throw new IllegalArgumentException("accounts per ip must be between 0 and " + MAX_ACCOUNTS_PER_IP);
        }
        if (vpnRefreshMinutes < MIN_REFRESH_MINUTES || vpnRefreshMinutes > MAX_REFRESH_MINUTES) {
            throw new IllegalArgumentException("blocklist refresh must be between " + MIN_REFRESH_MINUTES
                    + " and " + MAX_REFRESH_MINUTES + " minutes");
        }
        if (burstAccounts < 0 || burstAccounts > MAX_BURST_ACCOUNTS) {
            throw new IllegalArgumentException("burst accounts must be between 0 and " + MAX_BURST_ACCOUNTS);
        }
        if (burstWindowSeconds < MIN_BURST_WINDOW_SECONDS || burstWindowSeconds > MAX_BURST_WINDOW_SECONDS) {
            throw new IllegalArgumentException("burst window must be between " + MIN_BURST_WINDOW_SECONDS
                    + " and " + MAX_BURST_WINDOW_SECONDS + " seconds");
        }
        Objects.requireNonNull(accountPolicy, "accountPolicy");
        Objects.requireNonNull(vpnPolicy, "vpnPolicy");
        Objects.requireNonNull(burstPolicy, "burstPolicy");
        vpnLists = List.copyOf(Objects.requireNonNull(vpnLists, "vpnLists"));
        vpnLocalFile = vpnLocalFile == null ? "" : vpnLocalFile.trim();
    }

    /** Built-in defaults, matching the shipped {@code config.yml}. */
    public static VoidAuthAntiAbuseConfig defaults() {
        return new VoidAuthAntiAbuseConfig(DEFAULT_ACCOUNTS_PER_IP, Policy.BLOQUEAR, true,
                Policy.BLOQUEAR, DEFAULT_VPN_LISTS, "", 360, DEFAULT_BURST_ACCOUNTS,
                DEFAULT_BURST_WINDOW_SECONDS, Policy.BLOQUEAR);
    }

    /**
     * Reads and validates the anti-abuse settings from a YAML file.
     *
     * @param configFile path of the YAML file to read
     * @return an immutable snapshot with every missing key replaced by its default
     * @throws IOException when the file cannot be read or holds an invalid value
     */
    public static VoidAuthAntiAbuseConfig load(Path configFile) throws IOException {
        Objects.requireNonNull(configFile, "configFile");
        JsonNode root = MAPPER.readTree(configFile.toFile());
        if (root == null || root.isMissingNode()) root = MAPPER.createObjectNode();
        if (!root.isObject()) throw new IOException("VoidAuth configuration must be a mapping");

        JsonNode antiAbuse = firstSection(root, "anti-abuso", "anti-abuse");
        JsonNode vpn = firstSection(antiAbuse, "vpn", "anti-abuso.vpn");
        JsonNode antiBot = firstSection(antiAbuse, "anti-bot", "anti-bot");

        int accountsPerIp = readInt(antiAbuse, "contas-por-ip", "accounts-per-ip",
                DEFAULT_ACCOUNTS_PER_IP, "anti-abuso.contas-por-ip");
        Policy accountPolicy = readPolicy(antiAbuse, "comportamento", "behavior", Policy.BLOQUEAR,
                "anti-abuso.comportamento");
        boolean vpnEnabled = readBoolean(vpn, "habilitado", "enabled", true, "anti-abuso.vpn.habilitado");
        Policy vpnPolicy = readPolicy(vpn, "comportamento", "behavior", Policy.BLOQUEAR,
                "anti-abuso.vpn.comportamento");
        List<String> lists = readStringList(vpn, "listas", "lists", DEFAULT_VPN_LISTS,
                "anti-abuso.vpn.listas");
        String localFile = readString(vpn, "arquivo-local", "local-file", "", "anti-abuso.vpn.arquivo-local");
        int refreshMinutes = readInt(vpn, "atualizar-minutos", "refresh-minutes", 360,
                "anti-abuso.vpn.atualizar-minutos");
        int burstAccounts = readInt(antiBot, "contas-novas-por-ip", "new-accounts-per-ip",
                DEFAULT_BURST_ACCOUNTS, "anti-abuso.anti-bot.contas-novas-por-ip");
        int burstWindow = readInt(antiBot, "janela-segundos", "window-seconds",
                DEFAULT_BURST_WINDOW_SECONDS, "anti-abuso.anti-bot.janela-segundos");
        Policy burstPolicy = readPolicy(antiBot, "comportamento", "behavior", Policy.BLOQUEAR,
                "anti-abuso.anti-bot.comportamento");

        try {
            return new VoidAuthAntiAbuseConfig(accountsPerIp, accountPolicy, vpnEnabled, vpnPolicy,
                    lists, localFile, refreshMinutes, burstAccounts, burstWindow, burstPolicy);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Invalid VoidAuth anti-abuse configuration: " + ex.getMessage(), ex);
        }
    }

    /** True when the per-address account limit is active. */
    public boolean accountLimitEnabled() {
        return accountsPerIp > 0;
    }

    /** True when the burst detection is active. */
    public boolean burstDetectionEnabled() {
        return burstAccounts > 0;
    }

    private static JsonNode firstSection(JsonNode parent, String primary, String alternate) throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return com.fasterxml.jackson.databind.node.MissingNode.getInstance();
        if (!node.isObject()) throw new IOException(primary + " must be a mapping");
        return node;
    }

    private static int readInt(JsonNode parent, String primary, String alternate, int defaultValue, String path)
            throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isIntegralNumber()) throw new IOException(path + " must be an integer");
        if (!node.canConvertToInt()) throw new IOException(path + " is out of range");
        return node.intValue();
    }

    private static boolean readBoolean(JsonNode parent, String primary, String alternate, boolean defaultValue,
            String path) throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isBoolean()) throw new IOException(path + " must be true or false");
        return node.booleanValue();
    }

    private static String readString(JsonNode parent, String primary, String alternate, String defaultValue,
            String path) throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isTextual()) throw new IOException(path + " must be text");
        return node.textValue();
    }

    private static Policy readPolicy(JsonNode parent, String primary, String alternate, Policy defaultValue,
            String path) throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isTextual()) throw new IOException(path + " must be text");
        return Policy.parse(node.textValue(), path);
    }

    private static List<String> readStringList(JsonNode parent, String primary, String alternate,
            List<String> defaultValue, String path) throws IOException {
        JsonNode node = parent.path(primary);
        if (node.isMissingNode()) node = parent.path(alternate);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isArray()) throw new IOException(path + " must be a list");
        List<String> values = new ArrayList<>();
        for (JsonNode entry : node) {
            if (!entry.isTextual()) throw new IOException(path + " must hold only text entries");
            String value = entry.textValue().trim();
            if (!value.isEmpty()) values.add(value);
        }
        return List.copyOf(values);
    }
}
