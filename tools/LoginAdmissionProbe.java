import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import java.util.zip.InflaterInputStream;

/** Local 26.3 login probe. By default it only sends the fixed test password in dialog responses. */
public final class LoginAdmissionProbe {
    public static void main(String[] args) throws Exception {
        String name = args[0];
        int port = Integer.parseInt(args[1]);
        String password = args.length > 5 ? args[5] : "localtestpass824";
        try (Socket socket = new Socket()) {
            if (args.length > 4) socket.bind(new InetSocketAddress(args[4], 0));
            socket.connect(new InetSocketAddress("127.0.0.1", port), 10000);
            socket.setSoTimeout(12000);
            var input = new DataInputStream(socket.getInputStream());
            var output = new DataOutputStream(socket.getOutputStream());
            var handshake = new ByteArrayOutputStream();
            writeVarInt(handshake, 0);
            writeVarInt(handshake, 777);
            writeText(handshake, "127.0.0.1");
            handshake.write(port >>> 8);
            handshake.write(port);
            writeVarInt(handshake, 2);
            send(output, handshake.toByteArray());
            var hello = new ByteArrayOutputStream();
            writeVarInt(hello, 0);
            writeText(hello, name);
            UUID clientId = UUID.randomUUID();
            new DataOutputStream(hello).writeLong(clientId.getMostSignificantBits());
            new DataOutputStream(hello).writeLong(clientId.getLeastSignificantBits());
            send(output, hello.toByteArray());
            boolean compression = false;
            for (int attempt = 0; attempt < 8; attempt++) {
                try {
                    byte[] packet = input.readNBytes(readVarInt(input));
                    if (compression) {
                        var compressed = new DataInputStream(new ByteArrayInputStream(packet));
                        int uncompressedLength = readVarInt(compressed);
                        packet = uncompressedLength == 0 ? compressed.readAllBytes()
                                : new InflaterInputStream(compressed).readAllBytes();
                    }
                    var payload = new DataInputStream(new ByteArrayInputStream(packet));
                    int packetId = readVarInt(payload);
                    if (packetId == 3 && !compression) {
                        compression = true;
                        System.out.println(name + ": compression=" + readVarInt(payload));
                    } else if (packetId == 0) {
                        System.out.println(name + ": disconnect=" + readText(payload));
                        return;
                    } else {
                        System.out.println(name + ": login packet id=" + packetId);
                        if (packetId == 1 && args.length > 3 && args[3].equals("premium-fail")) {
                            var failure = new ByteArrayOutputStream();
                            writeVarInt(failure, 1); // encryption response with an empty token
                            writeVarInt(failure, 0);
                            writeVarInt(failure, 0);
                            sendCompressed(output, failure.toByteArray(), compression);
                        }
                        if (packetId == 2) {
                            if (args.length > 2 && args[2].equals("play"))
                                continueConfiguration(name, input, output, compression,
                                        args.length > 3 ? args[3] : "observe", password,
                                        args.length > 6 ? args[6].replace('+', ' ') : null);
                            return;
                        }
                    }
                } catch (java.io.EOFException | java.net.SocketTimeoutException ex) {
                    System.out.println(name + ": " + ex.getClass().getSimpleName());
                    return;
                }
            }
        }
    }

    private static void continueConfiguration(String name, DataInputStream input,
            DataOutputStream output, boolean compression, String action, String password,
            String extraCommand) throws Exception {
        sendCompressed(output, new byte[] {3}, compression); // login acknowledged
        int dialogSubmissions = 0;
        for (int attempt = 0; attempt < 200; attempt++) {
            try {
                byte[] packet = input.readNBytes(readVarInt(input));
                if (compression) {
                    var compressed = new DataInputStream(new ByteArrayInputStream(packet));
                    int uncompressedLength = readVarInt(compressed);
                    packet = uncompressedLength == 0 ? compressed.readAllBytes()
                            : new InflaterInputStream(compressed).readAllBytes();
                }
                var payload = new DataInputStream(new ByteArrayInputStream(packet));
                int packetId = readVarInt(payload);
                System.out.println(name + ": configuration packet id=" + packetId);
                if (packetId == 19) {
                    String dialogView = new String(payload.readAllBytes(), StandardCharsets.UTF_8);
                    boolean recoveryForm = dialogView.contains("Recover your VoidAuth account")
                            || dialogView.contains("Recuperar sua conta VoidAuth");
                    System.out.println(name + ": dialog=" + (recoveryForm ? "recovery"
                            : dialogView.contains("Register to VoidAuth") || dialogView.contains("Registrar no VoidAuth")
                            ? "register" : dialogView.contains("Login to VoidAuth")
                                    || dialogView.contains("Entrar no VoidAuth") ? "login" : "other"));
                    if (dialogView.contains("Enter and confirm your password.")
                            || dialogView.contains("Enter your password.")
                            || dialogView.contains("Enter the authenticator code")
                            || dialogView.contains("Digite sua senha.")
                            || dialogView.contains("Digite e confirme sua senha.")
                            || dialogView.contains("Digite o código do autenticador"))
                        System.out.println(name + ": dialog validation error shown");
                    System.out.println(name + ": dialog disconnect button="
                            + (dialogView.contains("Disconnect") || dialogView.contains("Desconectar")));
                    System.out.println(name + ": dialog recovery button="
                            + (dialogView.contains("Recovery") || dialogView.contains("Recuperação")));
                    if (dialogView.contains("Password reset. Log in with the new password.")
                            || dialogView.contains("Senha redefinida. Entre com a nova senha."))
                        System.out.println(name + ": recovery success shown");
                    if (action.equals("dialog-recovery") || action.equals("dialog-recovery-empty")) {
                        if (!recoveryForm && dialogSubmissions == 0) {
                            sendAction(output, compression, "voidauth:prejoin_recovery");
                            dialogSubmissions = 1;
                            System.out.println(name + ": submitted dialog recovery");
                        } else if (recoveryForm && dialogSubmissions == 1) {
                            sendRecoveryResponse(output, compression,
                                    action.equals("dialog-recovery-empty") ? "" : extraCommand,
                                    action.equals("dialog-recovery-empty") ? "" : password);
                            dialogSubmissions = 2;
                            System.out.println(name + ": submitted recovery response");
                        } else if (dialogSubmissions >= 2) {
                            sendDisconnect(output, compression);
                            dialogSubmissions++;
                            System.out.println(name + ": submitted dialog disconnect");
                        }
                    } else if (action.equals("dialog-disconnect")
                            || ((action.equals("dialog-empty-register") || action.equals("dialog-empty-login"))
                                    && dialogSubmissions > 0)) {
                        sendDisconnect(output, compression);
                        dialogSubmissions++;
                        System.out.println(name + ": submitted dialog disconnect");
                    }
                }
                if (packetId == 15) {
                    sendCompressed(output, new byte[] {7, 0}, compression); // select no known packs
                } else if (packetId == 19 && action.startsWith("dialog-")
                        && dialogSubmissions < (action.equals("dialog-malformed") ? 3 : 1)) {
                    sendDialogResponse(output, compression, action.equals("dialog-register")
                                    || action.equals("dialog-malformed") || action.equals("dialog-empty-register"),
                            action.equals("dialog-wrong"), action.equals("dialog-malformed"), password,
                            action.equals("dialog-empty-register") || action.equals("dialog-empty-login"));
                    dialogSubmissions++;
                    System.out.println(name + ": submitted test dialog response");
                } else if (packetId == 3) {
                    sendCompressed(output, new byte[] {3}, compression); // configuration finished
                    System.out.println(name + ": entered play protocol");
                    if (action.equals("register") || action.equals("login") || action.equals("unregister")) {
                        Thread.sleep(2000);
                        var command = new ByteArrayOutputStream();
                        writeVarInt(command, 7); // unsigned play chat command
                        writeText(command, action.equals("register")
                                ? "register " + password + " " + password
                                : action.equals("unregister")
                                        ? "unregister " + password + " " + password
                                        : "login " + password);
                        sendCompressed(output, command.toByteArray(), compression);
                        if (action.equals("register")) {
                            Thread.sleep(5000);
                            System.out.println(name + ": sent test registration command");
                        } else if (action.equals("unregister")) {
                            Thread.sleep(2000);
                            System.out.println(name + ": sent test unregistration command");
                        } else {
                            System.out.println(name + ": sent test login command");
                            observePlay(name, input, compression);
                        }
                    } else {
                        observePlay(name, input, compression, action.equals("force"));
                    }
                    if (extraCommand != null) {
                        Thread.sleep(2000);
                        var command = new ByteArrayOutputStream();
                        writeVarInt(command, 7); // unsigned play chat command
                        writeText(command, extraCommand);
                        sendCompressed(output, command.toByteArray(), compression);
                        System.out.println(name + ": sent extra command: " + extraCommand);
                        readReplies(name, input, compression, 6000);
                    }
                    return;
                } else if (packetId == 4 || packetId == 5) {
                    var response = new ByteArrayOutputStream();
                    writeVarInt(response, packetId);
                    response.write(payload.readAllBytes());
                    sendCompressed(output, response.toByteArray(), compression);
                } else if (packetId == 2) {
                    System.out.println(name + ": configuration disconnect=" + readText(payload));
                    return;
                }
            } catch (java.io.EOFException | java.net.SocketTimeoutException ex) {
                System.out.println(name + ": configuration " + ex.getClass().getSimpleName());
                return;
            }
        }
    }

    private static void readReplies(String name, DataInputStream input, boolean compression,
            long millis) throws Exception {
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(millis);
        int found = 0;
        int total = 0;
        while (System.nanoTime() < deadline) {
            try {
                byte[] packet = input.readNBytes(readVarInt(input));
                if (compression) {
                    var compressed = new DataInputStream(new ByteArrayInputStream(packet));
                    int uncompressedLength = readVarInt(compressed);
                    packet = uncompressedLength == 0 ? compressed.readAllBytes()
                            : new InflaterInputStream(compressed).readAllBytes();
                }
                total++;
                String view = new String(packet, StandardCharsets.UTF_8);
                int at = view.indexOf("VoidAuth");
                if (at < 0) at = view.indexOf("permission");
                if (at < 0) at = view.indexOf("Usage:");
                if (at < 0) at = view.indexOf("do not have permission");
                if (at >= 0) {
                    String excerpt = view.substring(at).replaceAll("[^\\x20-\\x7E]", "");
                    if (excerpt.length() > 300) excerpt = excerpt.substring(0, 300);
                    System.out.println(name + ": reply=" + excerpt);
                    found++;
                } else if (packet.length <= 1024) {
                    String excerpt = view.replaceAll("[^\\x20-\\x7E]", " ");
                    if (excerpt.length() > 300) excerpt = excerpt.substring(0, 300);
                    if (excerpt.matches(".*[A-Za-z]{3}.*"))
                        System.out.println(name + ": reply-raw=" + excerpt.trim());
                }
            } catch (java.io.EOFException | java.net.SocketTimeoutException ex) {
                break;
            }
        }
        System.out.println(name + ": reply packets=" + found + " total=" + total);
    }

    private static void sendDialogResponse(DataOutputStream output, boolean compression,
            boolean register, boolean wrongPassword, boolean malformed, String password,
            boolean empty) throws Exception {
        var nbt = new ByteArrayOutputStream();
        nbt.write(10); // unnamed root compound
        if (!malformed)
            writeStringTag(nbt, "password", empty ? "" : wrongPassword ? "wrong-test-password" : password);
        if (register && !malformed) writeStringTag(nbt, "confirmation", empty ? "" : password);
        nbt.write(0); // end compound
        var packet = new ByteArrayOutputStream();
        writeVarInt(packet, 8); // configuration custom click action
        writeText(packet, register ? "voidauth:prejoin_register" : "voidauth:prejoin_login");
        writeVarInt(packet, nbt.size());
        nbt.writeTo(packet);
        sendCompressed(output, packet.toByteArray(), compression);
    }

    private static void sendDisconnect(DataOutputStream output, boolean compression) throws Exception {
        sendAction(output, compression, "voidauth:prejoin_disconnect");
    }

    private static void sendAction(DataOutputStream output, boolean compression, String identifier) throws Exception {
        var packet = new ByteArrayOutputStream();
        writeVarInt(packet, 8); // configuration custom click action
        writeText(packet, identifier);
        writeVarInt(packet, 2);
        packet.write(10); // empty root compound
        packet.write(0);
        sendCompressed(output, packet.toByteArray(), compression);
    }

    private static void sendRecoveryResponse(DataOutputStream output, boolean compression,
            String code, String newPassword) throws Exception {
        var nbt = new ByteArrayOutputStream();
        nbt.write(10); // unnamed root compound
        writeStringTag(nbt, "code", code == null ? "" : code);
        writeStringTag(nbt, "new_password", newPassword);
        writeStringTag(nbt, "confirmation", newPassword);
        nbt.write(0); // end compound
        var packet = new ByteArrayOutputStream();
        writeVarInt(packet, 8); // configuration custom click action
        writeText(packet, "voidauth:prejoin_recovery_submit");
        writeVarInt(packet, nbt.size());
        nbt.writeTo(packet);
        sendCompressed(output, packet.toByteArray(), compression);
    }

    private static void writeStringTag(ByteArrayOutputStream output, String key, String value) throws Exception {
        output.write(8);
        byte[] name = key.getBytes(StandardCharsets.UTF_8);
        output.write(name.length >>> 8);
        output.write(name.length);
        output.write(name);
        byte[] text = value.getBytes(StandardCharsets.UTF_8);
        output.write(text.length >>> 8);
        output.write(text.length);
        output.write(text);
    }

    private static void observePlay(String name, DataInputStream input, boolean compression) throws Exception {
        observePlay(name, input, compression, false);
    }

    private static void observePlay(String name, DataInputStream input, boolean compression, boolean waitForForce) throws Exception {
        boolean automatic = false;
        boolean manual = false;
        boolean prompt = false;
        boolean forced = false;
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(waitForForce ? 20 : 8);
        for (int count = 0; count < 20000 && System.nanoTime() < deadline
                && !automatic && !manual && !forced; count++) {
            try {
                byte[] packet = input.readNBytes(readVarInt(input));
                if (compression) {
                    var compressed = new DataInputStream(new ByteArrayInputStream(packet));
                    int uncompressedLength = readVarInt(compressed);
                    packet = uncompressedLength == 0 ? compressed.readAllBytes()
                            : new InflaterInputStream(compressed).readAllBytes();
                }
                String view = new String(packet, StandardCharsets.UTF_8);
                automatic |= view.toLowerCase(Locale.ROOT).contains("automatic login for this ip");
                manual |= view.contains("authenticated.") || view.contains("autenticação concluída")
                        || view.contains("autenticación completada");
                forced |= view.contains("administrator authenticated your session");
                prompt |= view.contains("Use /login or /register") || view.contains("Use /register")
                        || view.contains("use /login");
            } catch (java.io.EOFException | java.net.SocketTimeoutException ex) {
                break;
            }
        }
        System.out.println(name + ": play prompt=" + prompt + " automatic=" + automatic
                + " manual=" + manual + " forced=" + forced);
    }

    private static void send(DataOutputStream output, byte[] packet) throws Exception {
        writeVarInt(output, packet.length);
        output.write(packet);
        output.flush();
    }

    private static void sendCompressed(DataOutputStream output, byte[] packet, boolean compression) throws Exception {
        if (!compression) {
            send(output, packet);
            return;
        }
        var framed = new ByteArrayOutputStream();
        writeVarInt(framed, 0);
        framed.write(packet);
        send(output, framed.toByteArray());
    }

    private static void writeText(java.io.OutputStream output, String text) throws Exception {
        byte[] encoded = text.getBytes(StandardCharsets.UTF_8);
        writeVarInt(output, encoded.length);
        output.write(encoded);
    }

    private static String readText(DataInputStream input) throws Exception {
        int length = readVarInt(input);
        if (length < 0 || length > 8192) throw new IllegalArgumentException("Invalid text length");
        return new String(input.readNBytes(length), StandardCharsets.UTF_8);
    }

    private static void writeVarInt(java.io.OutputStream output, int value) throws Exception {
        do {
            int part = value & 0x7f;
            value >>>= 7;
            output.write(value == 0 ? part : part | 0x80);
        } while (value != 0);
    }

    private static int readVarInt(DataInputStream input) throws Exception {
        int result = 0;
        for (int shift = 0; shift < 35; shift += 7) {
            int part = input.readUnsignedByte();
            result |= (part & 0x7f) << shift;
            if ((part & 0x80) == 0) return result;
        }
        throw new IllegalArgumentException("Invalid VarInt");
    }
}
