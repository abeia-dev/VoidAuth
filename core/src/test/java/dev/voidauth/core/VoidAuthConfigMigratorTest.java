package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Unit tests for the automatic config.yml migration across plugin updates. */
final class VoidAuthConfigMigratorTest {
    @TempDir Path directory;

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    /** Mini shipped template with pt-BR comments, mirroring the real config.yml shape. */
    private static final String TEMPLATE = String.join("\n",
            "# Configuração do VoidAuth (modelo de teste).",
            "# Idioma das mensagens. Exemplos: pt-BR, en.",
            "language: pt-BR",
            "",
            "authentication:",
            "  # Som tocado quando o jogador entra com sucesso.",
            "  success-sound: minecraft:entity.player.levelup",
            "  # Tempo limite de login, em segundos.",
            "  login-timeout-seconds: 45",
            "  rate-limit:",
            "    maximum-failures: 1",
            "    window-seconds: 300",
            "  # Login automático de jogadores offline pelo mesmo IP.",
            "  auto-login-offline: true",
            "",
            "connections:",
            "  # Conexões simultâneas por IP.",
            "  maximum-per-ip: 5",
            "",
            "storage:",
            "  mysql:",
            "    port: 3306",
            "");

    /** An older user config: customized values, no {@code auto-login-offline} key yet. */
    private static final String OLD_CONFIG = String.join("\n",
            "# Configuração do VoidAuth (modelo de teste).",
            "language: pt-BR",
            "authentication:",
            "  success-sound: minecraft:block.note_block.pling",
            "  login-timeout-seconds: 90",
            "  rate-limit:",
            "    maximum-failures: 3",
            "    window-seconds: 600",
            "connections:",
            "  maximum-per-ip: 2",
            "storage:",
            "  mysql:",
            "    port: 3307",
            "");

    private static VoidAuthConfigMigrator.TemplateSupplier template(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return () -> new ByteArrayInputStream(bytes);
    }

    /** Writes the user file (when present) and migrates with the given template. */
    private static VoidAuthConfigMigrator.Result migrate(Path folder, String templateText,
            String userText, RecordingLogger logger) throws IOException {
        if (userText != null) Files.writeString(folder.resolve("config.yml"), userText);
        return VoidAuthConfigMigrator.migrate(folder, "0.1.0", template(templateText), logger);
    }

    private static String merged(Path folder) throws IOException {
        return Files.readString(folder.resolve("config.yml"), StandardCharsets.UTF_8);
    }

    @Test void migratesOldConfigPreservingUserValuesAndAddingTemplateKeys() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        VoidAuthConfigMigrator.Result result = migrate(directory, TEMPLATE, OLD_CONFIG, logger);

        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        assertEquals(1, result.keysAdded());
        assertEquals(6, result.keysKept());
        assertNotNull(result.backup());
        assertEquals(1, logger.info.size());
        assertTrue(logger.info.get(0).contains("1 key(s) added"));
        assertTrue(logger.info.get(0).contains("6 user value(s) kept"));

        String text = merged(directory);
        // User values survive verbatim.
        assertTrue(text.contains("success-sound: minecraft:block.note_block.pling"));
        assertTrue(text.contains("login-timeout-seconds: 90"));
        assertTrue(text.contains("maximum-failures: 3"));
        assertTrue(text.contains("window-seconds: 600"));
        assertTrue(text.contains("maximum-per-ip: 2"));
        assertTrue(text.contains("port: 3307"));
        // Template-only keys arrive with their pt-BR comments.
        assertTrue(text.contains("# Login automático de jogadores offline pelo mesmo IP."));
        assertTrue(text.contains("auto-login-offline: true"));
        // Template comments survive everywhere else.
        assertTrue(text.contains("# Conexões simultâneas por IP."));
        assertTrue(text.contains("# Tempo limite de login, em segundos."));

        // The merged file is valid for the real runtime readers.
        VoidAuthRuntimeConfig runtime = VoidAuthRuntimeConfig.load(directory.resolve("config.yml"));
        assertEquals(90, runtime.loginTimeoutSeconds());
        assertEquals(2, runtime.maximumPerIp());
        assertEquals(3, runtime.maximumFailures());
        assertEquals(600, runtime.windowSeconds());
        assertEquals("minecraft:block.note_block.pling", runtime.successSound());
    }

    @Test void backupKeepsTheOriginalUserFileAndIsTimestamped() throws Exception {
        VoidAuthConfigMigrator.Result result = migrate(directory, TEMPLATE, OLD_CONFIG, new RecordingLogger());

        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        assertTrue(result.backup().getFileName().toString().matches("config\\.yml\\.bak-.+-\\d{8}-\\d{6}"));
        assertEquals(OLD_CONFIG, Files.readString(result.backup(), StandardCharsets.UTF_8));
        assertTrue(Files.exists(directory.resolve("config.migration")));
    }

    @Test void preservesUserOnlyUnknownKeysWithoutDuplicates() throws Exception {
        String old = OLD_CONFIG + "meu-campo: valor-customizado\n"
                + "authentication:\n  meu-intervalo: 7\n";
        VoidAuthConfigMigrator.Result result = migrate(directory, TEMPLATE, old, new RecordingLogger());

        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        String text = merged(directory);
        assertEquals(1, count(text, "meu-campo: valor-customizado"));
        assertEquals(1, count(text, "meu-intervalo: 7"));
        // Top-level unknown keys land in the trailing commented section.
        assertTrue(text.contains("keys preserved from your previous"));
        // Nested unknown keys stay inside the section they belong to.
        assertTrue(text.indexOf("meu-intervalo: 7") > text.indexOf("authentication:"));
        assertTrue(text.indexOf("meu-intervalo: 7") < text.indexOf("connections:"));

        JsonNode tree = YAML.readTree(text);
        assertEquals("valor-customizado", tree.at("/meu-campo").asText());
        assertEquals(7, tree.at("/authentication/meu-intervalo").intValue());
    }

    @Test void secondRunWithSameTemplateDoesNotRewriteAnything() throws Exception {
        VoidAuthConfigMigrator.Result first = migrate(directory, TEMPLATE, OLD_CONFIG, new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, first.outcome());
        byte[] afterFirst = Files.readAllBytes(directory.resolve("config.yml"));

        VoidAuthConfigMigrator.Result second = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                template(TEMPLATE), new RecordingLogger());

        assertEquals(VoidAuthConfigMigrator.Outcome.UNCHANGED, second.outcome());
        assertArrayEquals(afterFirst, Files.readAllBytes(directory.resolve("config.yml")));
        assertEquals(1, backups(directory).size());
    }

    @Test void languageChangeRelocalizesCommentsPreservingValues() throws Exception {
        var supplier = VoidAuthConfigMigrator.localizedTemplate(directory.resolve("config.yml"),
                "/config-{lang}.yml", "/config.yml");
        var first = VoidAuthConfigMigrator.migrate(directory, "0.1.0", supplier, new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.FRESH_INSTALL, first.outcome());
        String portuguese = Files.readString(directory.resolve("config.yml"), StandardCharsets.UTF_8);
        assertFalse(portuguese.contains("VoidAuth - configuration file"), "expected pt-BR comments");
        // The owner switches the language (and a custom timeout), then the server restarts.
        String edited = portuguese
                .replace("language: pt-BR", "language: en")
                .replace("login-timeout-seconds: 45", "login-timeout-seconds: 90");
        Files.writeString(directory.resolve("config.yml"), edited, StandardCharsets.UTF_8);
        var second = VoidAuthConfigMigrator.migrate(directory, "0.1.0", supplier, new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, second.outcome());
        String english = Files.readString(directory.resolve("config.yml"), StandardCharsets.UTF_8);
        assertTrue(english.contains("VoidAuth - configuration file"), "expected en comments");
        assertTrue(english.contains("login-timeout-seconds: 90"), "user value must be preserved");
        assertTrue(english.contains("language: en"), "user language must be preserved");
    }

    @Test void quotedLanguageStillSelectsTheLocalizedTemplate() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: \"en\"\n", StandardCharsets.UTF_8);
        var result = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                VoidAuthConfigMigrator.localizedTemplate(directory.resolve("config.yml"),
                        "/config-{lang}.yml", "/config.yml"),
                new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        String text = Files.readString(directory.resolve("config.yml"), StandardCharsets.UTF_8);
        assertTrue(text.contains("VoidAuth - configuration file"), "expected en comments");
    }

    @Test void missingTemplateLeavesUserConfigUntouchedWithWarning() throws Exception {
        Files.writeString(directory.resolve("config.yml"), OLD_CONFIG);
        RecordingLogger logger = new RecordingLogger();
        VoidAuthConfigMigrator.Result failed = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                () -> { throw new IOException("jar unreadable"); }, logger);

        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, failed.outcome());
        assertEquals(OLD_CONFIG, Files.readString(directory.resolve("config.yml")));
        assertFalse(logger.warnings.isEmpty());
        assertTrue(backups(directory).isEmpty());

        // A supplier that returns null (resource absent) fails the same way.
        RecordingLogger missing = new RecordingLogger();
        VoidAuthConfigMigrator.Result absent = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                () -> null, missing);
        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, absent.outcome());
        assertEquals(OLD_CONFIG, Files.readString(directory.resolve("config.yml")));
        assertFalse(missing.warnings.isEmpty());
    }

    @Test void corruptTemplateLeavesUserConfigUntouched() throws Exception {
        VoidAuthConfigMigrator.Result broken = migrate(directory, "key: [unclosed", OLD_CONFIG, new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, broken.outcome());
        assertEquals(OLD_CONFIG, Files.readString(directory.resolve("config.yml")));

        VoidAuthConfigMigrator.Result scalar = migrate(directory, "apenas-um-texto", OLD_CONFIG, new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, scalar.outcome());
        assertEquals(OLD_CONFIG, Files.readString(directory.resolve("config.yml")));
    }

    @Test void unreadableUserConfigLeftUntouchedWithWarning() throws Exception {
        VoidAuthConfigMigrator.Result malformed = migrate(directory, TEMPLATE, "authentication: [unclosed",
                new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, malformed.outcome());
        assertEquals("authentication: [unclosed", Files.readString(directory.resolve("config.yml")));

        VoidAuthConfigMigrator.Result notMapping = migrate(directory, TEMPLATE, "apenas-um-texto",
                new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.FAILED, notMapping.outcome());
        assertEquals("apenas-um-texto", Files.readString(directory.resolve("config.yml")));
    }

    @Test void freshInstallCopiesTemplateWithoutMigrationNoise() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        VoidAuthConfigMigrator.Result result = migrate(directory, TEMPLATE, null, logger);

        assertEquals(VoidAuthConfigMigrator.Outcome.FRESH_INSTALL, result.outcome());
        assertEquals(TEMPLATE, Files.readString(directory.resolve("config.yml")));
        assertTrue(Files.exists(directory.resolve("config.migration")));
        assertTrue(backups(directory).isEmpty());
        assertTrue(logger.info.isEmpty());
        assertTrue(logger.warnings.isEmpty());

        // The next boot with the same jar skips silently.
        VoidAuthConfigMigrator.Result again = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                template(TEMPLATE), new RecordingLogger());
        assertEquals(VoidAuthConfigMigrator.Outcome.UNCHANGED, again.outcome());
    }

    @Test void migratesAgainstShippedTemplateResource() throws Exception {
        String old = String.join("\n",
                "language: pt-BR",
                "server-name: MeuServidor",
                "authentication:",
                "  success-sound: minecraft:block.note_block.pling",
                "  login-timeout-seconds: 90",
                "  rate-limit:",
                "    maximum-failures: 3",
                "    window-seconds: 600",
                "    cooldown-seconds: 2",
                "connections:",
                "  maximum-per-ip: 2",
                "passwords:",
                "  minimum-length: 10",
                "  maximum-length: 64",
                "  blocked: [senha123, 123456789]",
                "storage:",
                "  mode: LOCAL",
                "  local:",
                "    file: contas.db",
                "  mysql:",
                "    host: localhost",
                "    port: 3307",
                "    database: voidauth",
                "    username: voidauth",
                "    password-env: VOIDAUTH_DB_PASSWORD",
                "    pool-size: 5",
                "");
        Files.writeString(directory.resolve("config.yml"), old);

        RecordingLogger logger = new RecordingLogger();
        VoidAuthConfigMigrator.Result result = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                () -> VoidAuthConfigMigrator.class.getResourceAsStream("/config.yml"), logger);

        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        assertTrue(result.keysAdded() > 0);
        assertTrue(result.keysKept() > 0);

        String text = merged(directory);
        assertTrue(text.contains("server-name: MeuServidor"));
        assertTrue(text.contains("success-sound: minecraft:block.note_block.pling"));
        assertTrue(text.contains("blocked: [senha123, 123456789]"));
        assertTrue(text.contains("port: 3307"));
        assertTrue(text.contains("atualizacao:"));
        assertTrue(text.contains("# Atualização automática"));
        assertTrue(text.contains("anti-abuso:"));
        assertTrue(text.contains("habilitado: true"));

        VoidAuthRuntimeConfig runtime = VoidAuthRuntimeConfig.load(directory.resolve("config.yml"));
        assertEquals(90, runtime.loginTimeoutSeconds());
        assertEquals(2, runtime.maximumPerIp());
        assertEquals(3, runtime.maximumFailures());
        assertEquals(600, runtime.windowSeconds());
        assertEquals(2, runtime.cooldownSeconds());

        VoidAuthStorageConfig storage = VoidAuthStorageConfig.load(directory);
        assertEquals(VoidAuthStorageConfig.Mode.LOCAL, storage.mode());
        assertEquals("contas.db", storage.localFile());
        assertEquals(3307, storage.port());
        assertTrue(Files.exists(result.backup()));
    }

    @Test void consoleSummaryGoesThroughTheResolver() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        Files.writeString(directory.resolve("config.yml"), OLD_CONFIG);
        VoidAuthConfigMigrator.Result result = VoidAuthConfigMigrator.migrate(directory, "0.1.0",
                template(TEMPLATE), logger, (key, placeholders, fallback) -> key + placeholders);
        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        assertEquals(1, logger.info.size());
        assertTrue(logger.info.get(0).startsWith("console.migration.summary"));
        assertTrue(logger.info.get(0).contains("added=1"));
    }

    @Test void fallbackResolverKeepsTheEnglishSummaryLine() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        Files.writeString(directory.resolve("config.yml"), OLD_CONFIG);
        VoidAuthConfigMigrator.Result result = migrate(directory, TEMPLATE, OLD_CONFIG, logger);
        assertEquals(VoidAuthConfigMigrator.Outcome.MIGRATED, result.outcome());
        assertTrue(logger.info.get(0).contains("1 key(s) added"));
        assertTrue(logger.info.get(0).contains("6 user value(s) kept"));
    }

    // ------------------------------------------------------------------ helpers

    private static long count(String text, String needle) {
        long total = 0;
        int index = 0;
        while ((index = text.indexOf(needle, index)) >= 0) {
            total++;
            index += needle.length();
        }
        return total;
    }

    private static List<Path> backups(Path folder) throws IOException {
        List<Path> found = new ArrayList<>();
        try (Stream<Path> entries = Files.list(folder)) {
            entries.filter(path -> path.getFileName().toString().contains(".bak-")).forEach(found::add);
        }
        return found;
    }

    /** Recording logger that captures INFO and WARNING lines for assertions. */
    private static final class RecordingLogger implements System.Logger {
        final List<String> info = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();

        @Override public String getName() { return "VoidAuth"; }

        @Override public boolean isLoggable(Level level) { return true; }

        @Override public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            if (level == Level.WARNING) warnings.add(msg);
            else if (level == Level.INFO) info.add(msg);
        }

        @Override public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            log(level, bundle, format, (Throwable) null);
        }
    }
}
