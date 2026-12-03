/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.awt.image.BufferedImage;
import org.junit.jupiter.api.Test;

final class VoidAuthQrCodeTest {
    @Test void authenticatorUriRoundTripsThroughQr() throws Exception {
        String uri = "otpauth://totp/VoidAuth:OfflineUser?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                + "&issuer=VoidAuth&algorithm=SHA1&digits=6&period=30";
        boolean[][] modules = VoidAuthQrCode.create(uri);
        assertEquals(modules.length, modules[0].length);
        BufferedImage image = new BufferedImage(modules.length * 4, modules.length * 4, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < modules.length; y++)
            for (int x = 0; x < modules[y].length; x++)
                for (int dy = 0; dy < 4; dy++)
                    for (int dx = 0; dx < 4; dx++)
                        image.setRGB(x * 4 + dx, y * 4 + dy, modules[y][x] ? 0x000000 : 0xFFFFFF);
        assertEquals(uri, new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(
                new BufferedImageLuminanceSource(image)))).getText());
        assertArrayEquals(modules, VoidAuthQrCode.create(uri));
        assertThrows(IllegalArgumentException.class, () -> VoidAuthQrCode.create("https://example.com"));
    }
}
