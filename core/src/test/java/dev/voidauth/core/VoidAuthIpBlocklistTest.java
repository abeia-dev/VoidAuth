package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

final class VoidAuthIpBlocklistTest {

    @Test void matchesIpv4CidrBoundaries() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse("45.33.32.0/24"));
        assertTrue(list.blocks("45.33.32.0"));
        assertTrue(list.blocks("45.33.32.255"));
        assertFalse(list.blocks("45.33.33.0"));
        assertFalse(list.blocks("45.33.31.255"));
    }

    @Test void matchesWideIpv4CidrAndSingleAddress() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse("45.0.0.0/8\n8.8.8.8"));
        assertTrue(list.blocks("45.255.255.255"));
        assertFalse(list.blocks("46.0.0.0"));
        assertTrue(list.blocks("8.8.8.8"));
        assertFalse(list.blocks("8.8.4.4"));
    }

    @Test void acceptsNetmaskSuffix() {
        var networks = VoidAuthIpBlocklist.parse("45.33.32.0/255.255.255.0");
        assertEquals(1, networks.size());
        assertEquals(24, networks.get(0).prefixLength());
        assertTrue(VoidAuthIpBlocklist.of(networks).blocks("45.33.32.7"));
        assertFalse(VoidAuthIpBlocklist.of(networks).blocks("45.33.33.7"));
    }

    @Test void readsHostsStyleLinesWithSeveralAddresses() {
        var networks = VoidAuthIpBlocklist.parse("1.2.3.4 example.com\n5.6.7.8 other.example");
        assertEquals(2, networks.size());
        var list = VoidAuthIpBlocklist.of(networks);
        assertTrue(list.blocks("1.2.3.4"));
        assertTrue(list.blocks("5.6.7.8"));
        assertFalse(list.blocks("example.com"));
    }

    @Test void ignoresCommentsAndInvalidEntries() {
        var networks = VoidAuthIpBlocklist.parse("# a comment\n// another comment\nnot-an-ip\n9.9.9.9");
        assertEquals(1, networks.size());
        assertTrue(VoidAuthIpBlocklist.of(networks).blocks("9.9.9.9"));
    }

    @Test void acceptsSchemeAndPort() {
        var networks = VoidAuthIpBlocklist.parse("http://5.6.7.8:8080\nsocks5://9.9.9.9:1080");
        assertEquals(2, networks.size());
        var list = VoidAuthIpBlocklist.of(networks);
        assertTrue(list.blocks("5.6.7.8"));
        assertTrue(list.blocks("9.9.9.9"));
    }

    @Test void matchesIpv6Networks() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse("2001:db8::/32\n2606:4700::/32"));
        assertTrue(list.blocks("2001:db8:1234::1"));
        assertFalse(list.blocks("2001:db9::1"));
        assertTrue(list.blocks("2606:4700:4700::1111"));
    }

    @Test void matchesCompressedAndExpandedIpv6() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse("2001:db8::/32"));
        assertTrue(list.blocks("2001:0db8:0000:0000:0000:0000:0000:0001"));
        assertTrue(list.blocks("2001:DB8::1"));
    }

    @Test void neverBlocksPrivateLoopbackAndLinkLocalAddresses() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse(
                "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8\n169.254.0.0/16\n"
                        + "fc00::/7\nfe80::/10\n::1/128"));
        assertFalse(list.blocks("10.1.2.3"));
        assertFalse(list.blocks("172.16.5.4"));
        assertFalse(list.blocks("192.168.1.1"));
        assertFalse(list.blocks("127.0.0.1"));
        assertFalse(list.blocks("169.254.10.10"));
        assertFalse(list.blocks("fc00::1"));
        assertFalse(list.blocks("fe80::1"));
        assertFalse(list.blocks("::1"));
    }

    @Test void emptyListBlocksNothing() {
        assertTrue(VoidAuthIpBlocklist.empty().isEmpty());
        assertFalse(VoidAuthIpBlocklist.empty().blocks("8.8.8.8"));
    }

    @Test void invalidAddressIsNeverBlocked() {
        var list = VoidAuthIpBlocklist.of(VoidAuthIpBlocklist.parse("8.8.8.8"));
        assertFalse(list.blocks("not-an-ip"));
        assertFalse(list.blocks(""));
        assertFalse(list.blocks(null));
        assertFalse(list.blocks("999.999.999.999"));
    }

    @Test void parseAcceptsEmptyContent() {
        assertEquals(List.of(), VoidAuthIpBlocklist.parse(null));
        assertEquals(List.of(), VoidAuthIpBlocklist.parse(""));
    }
}
