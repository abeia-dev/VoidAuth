/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import java.util.Map;

/** Creates the module matrix for an authenticator enrollment QR code. */
public final class VoidAuthQrCode {
    private VoidAuthQrCode() { }

    public static boolean[][] create(String contents) {
        if (contents == null || !contents.startsWith("otpauth://totp/") || contents.length() > 512)
            throw new IllegalArgumentException("Invalid authenticator QR contents");
        try {
            BitMatrix matrix = new QRCodeWriter().encode(contents, BarcodeFormat.QR_CODE, 0, 0, Map.of(
                    EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M,
                    EncodeHintType.CHARACTER_SET, "UTF-8",
                    EncodeHintType.MARGIN, 4));
            boolean[][] modules = new boolean[matrix.getHeight()][matrix.getWidth()];
            for (int y = 0; y < matrix.getHeight(); y++)
                for (int x = 0; x < matrix.getWidth(); x++) modules[y][x] = matrix.get(x, y);
            return modules;
        } catch (WriterException ex) {
            throw new IllegalArgumentException("Could not encode authenticator QR code", ex);
        }
    }
}
