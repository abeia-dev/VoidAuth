/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Map;

/** Selects a local server file or an external MySQL database from config.yml. */
public record VoidAuthStorageConfig(Mode mode, String localFile, String host, int port,
        String database, String username, String passwordEnv, int poolSize) {
    public enum Mode { LOCAL, MYSQL }

    public static VoidAuthStorageConfig load(Path dataFolder) throws IOException {
        Files.createDirectories(dataFolder);
        Path config = dataFolder.resolve("config.yml");
        if (Files.notExists(config)) {
            try (InputStream bundled = VoidAuthStorageConfig.class.getResourceAsStream("/config.yml")) {
                if (bundled == null) throw new IOException("Bundled config.yml is missing");
                Files.copy(bundled, config);
            }
        }
        JsonNode root = new ObjectMapper(new YAMLFactory()).readTree(config.toFile());
        if (root == null || !root.path("storage").isObject()) throw new IOException("Invalid storage configuration");
        JsonNode storage = root.path("storage");
        Mode mode;
        try {
            mode = Mode.valueOf(storage.path("mode").asText("LOCAL").toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new IOException("Unsupported storage mode", ex);
        }
        JsonNode local = storage.path("local");
        JsonNode mysql = storage.path("mysql");
        String file = local.path("file").asText("accounts.db");
        String host = mysql.path("host").asText("localhost");
        int port = mysql.path("port").asInt(3306);
        String database = mysql.path("database").asText("voidauth");
        String username = mysql.path("username").asText("voidauth");
        String passwordEnv = mysql.path("password-env").asText("VOIDAUTH_DB_PASSWORD");
        int poolSize = mysql.path("pool-size").asInt(5);
        if (!file.matches("[A-Za-z0-9_-]+\\.db") || !host.matches("[A-Za-z0-9.:-]{1,253}")
                || port < 1 || port > 65535 || !database.matches("[A-Za-z0-9_]{1,64}")
                || !username.matches("[A-Za-z0-9_]{1,64}")
                || !passwordEnv.matches("[A-Za-z_][A-Za-z0-9_]*")
                || poolSize < 1 || poolSize > 32) {
            throw new IOException("Invalid storage setting");
        }
        return new VoidAuthStorageConfig(mode, file, host, port, database, username, passwordEnv, poolSize);
    }

    public VoidAuthAccountStore open(Path dataFolder, Map<String, String> environment) throws Exception {
        if (mode == Mode.LOCAL) {
            return VoidAuthAccountStore.sqlite(dataFolder.resolve(localFile), 1);
        }
        String password = environment.get(passwordEnv);
        if (password == null || password.isEmpty()) throw new SQLException("MySQL password environment variable is missing");
        String url = "jdbc:mysql://" + host + ":" + port + "/" + database
                + "?sslMode=VERIFY_IDENTITY&serverTimezone=UTC";
        return new VoidAuthAccountStore(url, username, password, poolSize);
    }
}
