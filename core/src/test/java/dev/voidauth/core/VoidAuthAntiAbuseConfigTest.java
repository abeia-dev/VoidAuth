package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAntiAbuseConfigTest {
    @TempDir Path directory;

    @Test void loadsTheAntiAbuseSection() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, """
                language: pt-BR
                anti-abuso:
                  contas-por-ip: 3
                  comportamento: SOMENTE_AVISO
                  vpn:
                    habilitado: false
                    comportamento: BLOQUEAR
                    listas:
                      - https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt
                    arquivo-local: listas/local.txt
                    atualizar-minutos: 120
                  anti-bot:
                    contas-novas-por-ip: 4
                    janela-segundos: 90
                    comportamento: SOMENTE_AVISO
                """);
        var config = VoidAuthAntiAbuseConfig.load(file);
        assertEquals(3, config.accountsPerIp());
        assertEquals(VoidAuthAntiAbuseConfig.Policy.SOMENTE_AVISO, config.accountPolicy());
        assertFalse(config.vpnEnabled());
        assertEquals(VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, config.vpnPolicy());
        assertEquals(1, config.vpnLists().size());
        assertEquals("listas/local.txt", config.vpnLocalFile());
        assertEquals(120, config.vpnRefreshMinutes());
        assertEquals(4, config.burstAccounts());
        assertEquals(90, config.burstWindowSeconds());
        assertEquals(VoidAuthAntiAbuseConfig.Policy.SOMENTE_AVISO, config.burstPolicy());
    }

    @Test void missingSectionKeepsTheDefaults() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, "language: en\n");
        var config = VoidAuthAntiAbuseConfig.load(file);
        assertEquals(VoidAuthAntiAbuseConfig.DEFAULT_ACCOUNTS_PER_IP, config.accountsPerIp());
        assertEquals(VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, config.accountPolicy());
        assertTrue(config.vpnEnabled());
        assertEquals(VoidAuthAntiAbuseConfig.DEFAULT_VPN_LISTS, config.vpnLists());
        assertEquals(VoidAuthAntiAbuseConfig.DEFAULT_BURST_ACCOUNTS, config.burstAccounts());
    }

    @Test void zeroDisablesTheAccountLimit() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, "anti-abuso:\n  contas-por-ip: 0\n");
        var config = VoidAuthAntiAbuseConfig.load(file);
        assertEquals(0, config.accountsPerIp());
        assertFalse(config.accountLimitEnabled());
    }

    @Test void rejectsInvalidValues() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, "anti-abuso:\n  contas-por-ip: -1\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthAntiAbuseConfig.load(file));

        Files.writeString(file, "anti-abuso:\n  comportamento: QUALQUER\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthAntiAbuseConfig.load(file));

        Files.writeString(file, "anti-abuso:\n  vpn:\n    atualizar-minutos: 1\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthAntiAbuseConfig.load(file));
    }

    @Test void acceptsTheEnglishAliases() throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, """
                anti-abuse:
                  accounts-per-ip: 2
                  behavior: WARN
                  vpn:
                    enabled: false
                    refresh-minutes: 60
                  anti-bot:
                    new-accounts-per-ip: 0
                    window-seconds: 30
                """);
        var config = VoidAuthAntiAbuseConfig.load(file);
        assertEquals(2, config.accountsPerIp());
        assertEquals(VoidAuthAntiAbuseConfig.Policy.SOMENTE_AVISO, config.accountPolicy());
        assertFalse(config.vpnEnabled());
        assertEquals(60, config.vpnRefreshMinutes());
        assertFalse(config.burstDetectionEnabled());
    }
}
