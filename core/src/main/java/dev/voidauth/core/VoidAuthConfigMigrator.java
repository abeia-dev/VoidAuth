package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Carries the user's {@code config.yml} customizations across plugin updates.
 *
 * <p>When the plugin starts, the installed {@code config.yml} is compared with the bundled
 * template (the jar resource {@code /config.yml}). If the template changed, a merged file is
 * written: it starts from the template (so new keys and their pt-BR comments are present) and
 * overlays the user's current value for every key that exists in both files. Unknown user-only
 * keys are preserved — top-level ones in a trailing commented section, nested ones inside the
 * section they belong to. A timestamped backup ({@code config.yml.bak-<oldVersion>-<timestamp>})
 * is written before the first rewrite.</p>
 *
 * <p>The migration is fail-safe: reading, merging or writing failures never touch the installed
 * file and only log a warning. It is idempotent: the SHA-256 of the shipped template is recorded
 * in a small {@code config.migration} marker file, so a boot with an unchanged jar never rewrites
 * anything. A fresh install (no {@code config.yml} yet) simply copies the template byte-for-byte.</p>
 */
public final class VoidAuthConfigMigrator {

    /** Name of the bundled template inside the plugin jar. */
    private static final String TEMPLATE_RESOURCE = "/config.yml";
    /** Marker file recording the template hash of the last applied migration. */
    private static final String MARKER_FILE = "config.migration";

    /** Shared mapper; Jackson mappers are thread safe once configured. */
    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    /** Mapping entry: a bare key followed by a colon and an optional inline value. */
    private static final Pattern ENTRY = Pattern.compile("([A-Za-z0-9_.-]+):(.*)");
    /** Keys that are safe to write unquoted. */
    private static final Pattern PLAIN_KEY = Pattern.compile("[A-Za-z0-9_-]+");

    /** Supplies the shipped template; platform adapters pass their own resource lookup. */
    @FunctionalInterface public interface TemplateSupplier {
        InputStream open() throws IOException;
    }

    /** Terminal status of one migration attempt. */
    public enum Outcome { MIGRATED, UNCHANGED, FRESH_INSTALL, FAILED }

    /** Summary of one migration attempt; {@code backup} is null when no backup was written. */
    public record Result(Outcome outcome, int keysAdded, int keysKept, Path backup) { }

    private static final Pattern LANGUAGE_LINE = Pattern.compile("(?m)^language:\\s*(\\S+).*");

    /**
     * Template supplier that follows the {@code language:} value already written in the
     * installed config, so changing the language (in the YAML or through the setup wizard)
     * localizes the shipped comments on the next restart. Unknown languages fall back to
     * the default template; variable names themselves never change.
     */
    public static TemplateSupplier localizedTemplate(Path configFile, String resourceTemplate,
            String defaultResource) {
        return () -> {
            String language = canonicalLanguage(readLanguage(configFile));
            String resource = resourceTemplate.replace("{lang}", language);
            InputStream in = VoidAuthConfigMigrator.class.getResourceAsStream(resource);
            return in != null ? in : VoidAuthConfigMigrator.class.getResourceAsStream(defaultResource);
        };
    }

    private static String canonicalLanguage(String language) {
        for (String known : VoidAuthI18n.LANGUAGES)
            if (known.equalsIgnoreCase(language)) return known;
        return "pt-BR";
    }

    private static String readLanguage(Path configFile) {
        try {
            if (Files.isRegularFile(configFile)) {
                var matcher = LANGUAGE_LINE.matcher(Files.readString(configFile, StandardCharsets.UTF_8));
                if (matcher.find()) {
                    String value = matcher.group(1).trim();
                    if (value.length() >= 2
                            && ((value.startsWith("\"") && value.endsWith("\""))
                            || (value.startsWith("'") && value.endsWith("'")))) {
                        value = value.substring(1, value.length() - 1);
                    }
                    return value;
                }
            }
        } catch (Exception ignored) {
            // Fall through to the default template.
        }
        return "pt-BR";
    }

    private VoidAuthConfigMigrator() { }

    /**
     * Migrates {@code dataFolder/config.yml} against the bundled {@code /config.yml} template,
     * logging through {@code System.getLogger("VoidAuth")}. Never throws.
     */
    public static Result migrate(Path dataFolder, String pluginVersion) {
        return migrate(dataFolder, pluginVersion,
                () -> VoidAuthConfigMigrator.class.getResourceAsStream(TEMPLATE_RESOURCE),
                System.getLogger("VoidAuth"));
    }

    /**
     * Migrates {@code dataFolder/config.yml} against the supplied template. Never throws and never
     * leaves the installed file in a broken state: any failure keeps the original file untouched
     * and logs a warning.
     *
     * @param dataFolder the plugin data folder holding {@code config.yml}
     * @param pluginVersion running plugin version, recorded in the marker and backup names
     * @param template supplier of the shipped {@code config.yml} template
     * @param logger target for the summary and warning lines
     * @return a summary; never null
     */
    public static Result migrate(Path dataFolder, String pluginVersion, TemplateSupplier template,
            System.Logger logger) {
        return migrate(dataFolder, pluginVersion, template, logger, VoidAuthMessageResolver.englishOnly());
    }

    /**
     * Migrates with translated console lines.
     *
     * @param console resolves the translated log lines; fail-safe, never null
     * @return a summary; never null
     */
    public static Result migrate(Path dataFolder, String pluginVersion, TemplateSupplier template,
            System.Logger logger, VoidAuthMessageResolver console) {
        Objects.requireNonNull(dataFolder, "dataFolder");
        Objects.requireNonNull(console, "console");
        System.Logger log = logger != null ? logger : System.getLogger("VoidAuth");
        try {
            return run(dataFolder, pluginVersion, template, log, console);
        } catch (Exception ex) {
            log.log(System.Logger.Level.WARNING, console.resolve("console.migration.failed",
                    java.util.Map.of("error", String.valueOf(ex)),
                    "Config migration failed; keeping the existing config.yml unchanged: {error}"));
            return new Result(Outcome.FAILED, 0, 0, null);
        }
    }

    private static Result run(Path dataFolder, String pluginVersion, TemplateSupplier template,
            System.Logger log, VoidAuthMessageResolver console) throws IOException {
        Files.createDirectories(dataFolder);
        byte[] templateBytes = readTemplate(template, log, console);
        if (templateBytes == null) return new Result(Outcome.FAILED, 0, 0, null);
        String hash = sha256(templateBytes);
        String version = sanitizeVersion(pluginVersion);
        Path config = dataFolder.resolve("config.yml");
        Path marker = dataFolder.resolve(MARKER_FILE);

        String[] recorded = readMarker(marker);
        if (Files.notExists(config)) {
            // Fresh install: place the bundled template byte-for-byte; the runtime readers take it from here.
            writeAtomic(config, templateBytes);
            writeMarker(marker, hash, version);
            return new Result(Outcome.FRESH_INSTALL, 0, 0, null);
        }
        if (recorded != null && recorded.length > 0 && recorded[0].equals(hash))
            return new Result(Outcome.UNCHANGED, 0, 0, null);

        String userText = Files.readString(config, StandardCharsets.UTF_8);
        JsonNode userTree = YAML.readTree(userText);
        JsonNode templateTree = YAML.readTree(new String(templateBytes, StandardCharsets.UTF_8));
        if (templateTree == null || !templateTree.isObject()) {
            log.log(System.Logger.Level.WARNING, console.resolve("console.migration.template-invalid",
                    "Config migration skipped: the bundled config.yml template is invalid; "
                            + "keeping the installed config.yml unchanged."));
            return new Result(Outcome.FAILED, 0, 0, null);
        }
        if (userTree == null || !userTree.isObject()) {
            log.log(System.Logger.Level.WARNING, console.resolve("console.migration.user-invalid",
                    "Config migration skipped: config.yml is not a valid YAML mapping; keeping it unchanged."));
            return new Result(Outcome.FAILED, 0, 0, null);
        }

        Merge merged = merge(new String(templateBytes, StandardCharsets.UTF_8), templateTree, userTree);
        if (merged.text().equals(userText.replace("\r", ""))) {
            writeMarker(marker, hash, version);
            return new Result(Outcome.UNCHANGED, 0, 0, null);
        }
        if (isCorrupt(merged.text())) {
            throw new IOException("merged configuration is not a valid YAML mapping");
        }

        Path backup = backup(config, previousVersion(recorded));
        writeAtomic(config, merged.text().getBytes(StandardCharsets.UTF_8));
        writeMarker(marker, hash, version);
        log.log(System.Logger.Level.INFO, console.resolve("console.migration.summary",
                java.util.Map.of("added", String.valueOf(merged.added()),
                        "kept", String.valueOf(merged.kept()),
                        "backup", backup.getFileName().toString()),
                "Config migration: {added} key(s) added, {kept} user value(s) kept, backup {backup} written."));
        return new Result(Outcome.MIGRATED, merged.added(), merged.kept(), backup);
    }

    private static byte[] readTemplate(TemplateSupplier template, System.Logger log,
            VoidAuthMessageResolver console) throws IOException {
        try (InputStream in = template.open()) {
            if (in == null) {
                log.log(System.Logger.Level.WARNING, console.resolve("console.migration.template-missing",
                        "Config migration skipped: the bundled config.yml template is missing; "
                                + "keeping the installed config.yml unchanged."));
                return null;
            }
            return in.readAllBytes();
        }
    }

    // ------------------------------------------------------------------ merge

    private record Merge(String text, int added, int kept) { }

    /** A template value that can carry a user value: an inline scalar/flow or a block value. */
    private record Slot(List<String> path, int start, int end, int indent, String key, boolean inline) { }

    /** A mapping context that can host user-only keys. */
    private record Host(List<String> path, int indent, int start, int end, Set<String> childKeys, boolean root) { }

    private record Extra(String key, JsonNode value) { }

    private record Edit(int start, int end, boolean insert, List<String> replacement) {
        static Edit replace(int start, int end, List<String> replacement) {
            return new Edit(start, end, false, replacement);
        }

        static Edit insert(int at, List<String> replacement) {
            return new Edit(at, at, true, replacement);
        }
    }

    private record Scan(List<Slot> slots, List<Host> hosts) { }

    /**
     * Rebuilds the template text with the user's values overlaid on every shared key. The template
     * lines (and therefore its pt-BR comments) are kept verbatim; only value-bearing segments are
     * replaced, so the result is a superset of the template with the user's customizations.
     */
    private static Merge merge(String templateText, JsonNode templateTree, JsonNode userTree) throws IOException {
        List<String> lines = new ArrayList<>(Arrays.asList(templateText.split("\n", -1)));
        lines.replaceAll(line -> line.endsWith("\r") ? line.substring(0, line.length() - 1) : line);
        Scan scan = scan(lines);

        List<Edit> edits = new ArrayList<>();
        Set<String> replaced = new LinkedHashSet<>();
        int added = 0;
        int kept = 0;

        // Values present in both files: overlay the user's value on the template line.
        for (Slot slot : scan.slots()) {
            String pointer = pointer(slot.path());
            JsonNode templateValue = templateTree.at(pointer);
            JsonNode userValue = userTree.at(pointer);
            if (userValue.isMissingNode()) {
                added++;
                continue;
            }
            if (templateValue.equals(userValue)) continue;
            replaced.add(pointer);
            kept++;
            if (slot.inline() && !userValue.isObject()) {
                edits.add(Edit.replace(slot.start(), slot.start() + 1, List.of(
                        " ".repeat(slot.indent()) + slot.key() + ": "
                                + (userValue.isArray() ? flow(userValue) : scalar(userValue)))));
            } else {
                edits.add(Edit.replace(slot.start(), slot.end(), emitKeyValue(slot.key(), userValue, slot.indent())));
            }
        }

        // User-only keys: keep every unknown key inside the section it belongs to. A user value that
        // replaced a whole template section with a scalar cannot be written live without breaking
        // the template structure, so it is kept as a comment instead (never lost, never corrupting).
        Map<String, List<Extra>> pending = new LinkedHashMap<>();
        List<String> conflicts = new ArrayList<>();
        for (Host host : scan.hosts()) {
            String pointer = pointer(host.path());
            if (replaced.contains(pointer)) continue;
            JsonNode userValue = userTree.at(pointer);
            if (host.root()) {
                if (userValue.isObject()) {
                    for (String key : fieldNames(userValue)) {
                        if (!host.childKeys().contains(key))
                            pending.computeIfAbsent(pointer, ignored -> new ArrayList<>())
                                    .add(new Extra(key, userValue.get(key)));
                    }
                }
                continue;
            }
            if (!userValue.isObject()) {
                if (!userValue.isMissingNode()) {
                    String dotted = String.join(".", host.path());
                    conflicts.add(dotted + ": " + scalar(userValue));
                }
                continue;
            }
            for (String key : fieldNames(userValue)) {
                if (!host.childKeys().contains(key))
                    pending.computeIfAbsent(pointer, ignored -> new ArrayList<>())
                            .add(new Extra(key, userValue.get(key)));
            }
        }

        int extraCount = 0;
        for (Host host : scan.hosts()) {
            List<Extra> extras = pending.get(pointer(host.path()));
            if (extras == null || extras.isEmpty()) continue;
            extraCount += extras.size();
            List<String> block = new ArrayList<>();
            if (host.root()) {
                block.add("");
                block.add("# ============================================================");
                block.add("# Chaves preservadas da sua configuração anterior que não fazem");
                block.add("# parte desta versão do VoidAuth (keys preserved from your previous");
                block.add("# configuration). Revise e remova se não precisar mais delas.");
                block.add("# ============================================================");
                for (Extra extra : extras) block.addAll(emitKeyValue(extra.key(), extra.value(), 0));
            } else {
                block.add(" ".repeat(host.indent())
                        + "# Chaves preservadas da configuração anterior (não reconhecidas nesta versão).");
                for (Extra extra : extras) block.addAll(emitKeyValue(extra.key(), extra.value(), host.indent() + 2));
            }
            edits.add(Edit.insert(insertionPoint(lines, host), block));
        }
        kept += extraCount;
        if (!conflicts.isEmpty()) {
            List<String> block = new ArrayList<>();
            block.add("");
            block.add("# Valores da sua configuração anterior que a nova versão substituiu por");
            block.add("# seções próprias (original values kept as comments):");
            for (String conflict : conflicts) block.add("# " + conflict);
            edits.add(Edit.insert(lines.size(), block));
            kept += conflicts.size();
        }

        edits.sort((a, b) -> {
            if (a.start() != b.start()) return Integer.compare(b.start(), a.start());
            return Boolean.compare(a.insert(), b.insert()); // replacements first at the same index
        });
        for (Edit edit : edits) {
            if (edit.insert()) {
                lines.addAll(edit.start(), edit.replacement());
            } else {
                lines.subList(edit.start(), edit.end()).clear();
                lines.addAll(edit.start(), edit.replacement());
            }
        }
        return new Merge(String.join("\n", lines), added, kept);
    }

    /** True when the merged text does not parse back into a YAML mapping. */
    private static boolean isCorrupt(String text) {
        try {
            JsonNode node = YAML.readTree(text);
            return node == null || !node.isObject();
        } catch (IOException ex) {
            return true;
        }
    }

    /** Index where extra keys are inserted: after the section content, before trailing comments. */
    private static int insertionPoint(List<String> lines, Host host) {
        int at = Math.min(host.end(), lines.size());
        int floor = host.start() + 1;
        while (at > floor) {
            String previous = lines.get(at - 1);
            int indent = indentOf(previous);
            if (indent >= 0) {
                boolean comment = previous.charAt(indent) == '#';
                if (!comment || indent <= host.indent()) break;
            }
            at--;
        }
        return Math.max(at, floor);
    }

    // ------------------------------------------------------------------ template scan

    /** Open mapping entry while scanning the template lines. */
    private static final class OpenBlock {
        final List<String> path;
        final int indent;
        final int start;
        final String key;
        int end = -1;
        boolean inline;
        boolean sequence;
        boolean container;
        final Set<String> childKeys = new LinkedHashSet<>();

        OpenBlock(List<String> path, int indent, int start, String key) {
            this.path = path;
            this.indent = indent;
            this.start = start;
            this.key = key;
        }

        List<String> child(String name) {
            List<String> joined = new ArrayList<>(path);
            joined.add(name);
            return joined;
        }
    }

    /**
     * Walks the template lines once, mapping every dotted key path to the line range that holds its
     * value. The template is a simple block YAML document; anything unexpected fails the scan and
     * therefore the migration (fail-safe), leaving the installed file untouched.
     */
    private static Scan scan(List<String> lines) throws IOException {
        List<Slot> slots = new ArrayList<>();
        List<Host> hosts = new ArrayList<>();
        List<OpenBlock> stack = new ArrayList<>();
        OpenBlock root = new OpenBlock(new ArrayList<>(), -1, 0, null);
        stack.add(root);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int indent = indentOf(line);
            if (indent < 0) continue; // blank line
            String trimmed = line.substring(indent);
            if (trimmed.charAt(0) == '#') continue; // comment
            if (trimmed.charAt(0) == '-' && (trimmed.length() == 1 || trimmed.charAt(1) == ' ')) {
                attachSequenceItem(stack, i, indent);
                continue;
            }
            Matcher entry = ENTRY.matcher(trimmed);
            if (!entry.matches()) throw new IOException("unsupported template structure at line " + (i + 1));
            String key = entry.group(1);
            String rest = entry.group(2).trim();
            while (stack.get(stack.size() - 1).indent >= indent) {
                close(stack.remove(stack.size() - 1), i, slots, hosts, root);
            }
            OpenBlock parent = stack.get(stack.size() - 1);
            parent.childKeys.add(key);
            parent.container = true;
            OpenBlock block = new OpenBlock(parent.child(key), indent, i, key);
            stack.add(block);
            if (!rest.isEmpty()) {
                block.inline = true;
                block.end = i + 1;
                close(block, i + 1, slots, hosts, root);
                stack.remove(stack.size() - 1);
            }
        }
        while (stack.size() > 1) close(stack.remove(stack.size() - 1), lines.size(), slots, hosts, root);
        close(root, lines.size(), slots, hosts, root);
        return new Scan(slots, hosts);
    }

    private static void attachSequenceItem(List<OpenBlock> stack, int line, int indent) throws IOException {
        // A valid sequence item always belongs to the innermost open block, so nothing needs to be
        // closed here; a deeper open block means the template is not shaped as expected.
        if (stack.get(stack.size() - 1).indent > indent) {
            throw new IOException("unsupported template sequence at line " + (line + 1));
        }
        OpenBlock top = stack.get(stack.size() - 1);
        if (top.sequence) {
            top.end = line + 1;
            return;
        }
        if (top.inline || top.container || top.indent < 0) {
            throw new IOException("unsupported template sequence at line " + (line + 1));
        }
        top.sequence = true;
        top.end = line + 1;
    }

    private static void close(OpenBlock block, int end, List<Slot> slots, List<Host> hosts, OpenBlock root) {
        if (block.end < 0) block.end = end;
        if (block.indent < 0) { // document root: a host only, never a value slot
            hosts.add(new Host(block.path, block.indent, block.start, block.end,
                    Set.copyOf(block.childKeys), true));
            return;
        }
        if (block.inline) {
            slots.add(new Slot(block.path, block.start, block.end, block.indent, block.key, true));
            return;
        }
        if (block.sequence) {
            slots.add(new Slot(block.path, block.start, block.end, block.indent, block.key, false));
            return;
        }
        if (block.container) {
            hosts.add(new Host(block.path, block.indent, block.start, block.end,
                    Set.copyOf(block.childKeys), false));
            return;
        }
        // Empty value (`key:` with nothing following): both a null value slot and a possible host.
        slots.add(new Slot(block.path, block.start, block.end, block.indent, block.key, false));
        hosts.add(new Host(block.path, block.indent, block.start, block.end,
                Set.copyOf(block.childKeys), false));
    }

    private static int indentOf(String line) {
        int index = 0;
        while (index < line.length() && line.charAt(index) == ' ') index++;
        return index == line.length() ? -1 : index;
    }

    private static String pointer(List<String> path) {
        StringBuilder builder = new StringBuilder();
        for (String segment : path) {
            builder.append('/');
            builder.append(segment.replace("~", "~0").replace("/", "~1"));
        }
        return builder.toString();
    }

    private static List<String> fieldNames(JsonNode object) {
        List<String> names = new ArrayList<>();
        for (Iterator<String> it = object.fieldNames(); it.hasNext(); ) names.add(it.next());
        return names;
    }

    // ------------------------------------------------------------------ YAML rendering

    /** Renders a scalar the way the shipped template writes its values. */
    private static String scalar(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) return "null";
        if (node.isBoolean()) return node.booleanValue() ? "true" : "false";
        if (node.isNumber()) return node.asText();
        return quoteIfNeeded(node.asText());
    }

    /** Renders a value in flow style for single-line replacements ({@code [a, b]}). */
    private static String flow(JsonNode node) {
        if (node.isArray()) {
            StringBuilder builder = new StringBuilder("[");
            for (int i = 0; i < node.size(); i++) {
                if (i > 0) builder.append(", ");
                builder.append(flow(node.get(i)));
            }
            return builder.append(']').toString();
        }
        if (node.isObject()) {
            StringBuilder builder = new StringBuilder("{");
            List<String> names = fieldNames(node);
            for (int i = 0; i < names.size(); i++) {
                if (i > 0) builder.append(", ");
                builder.append(safeKey(names.get(i))).append(": ").append(flow(node.get(names.get(i))));
            }
            return builder.append('}').toString();
        }
        return scalar(node);
    }

    /** Renders {@code key: value} (and nested containers) in the template's block style. */
    private static List<String> emitKeyValue(String key, JsonNode value, int indent) {
        List<String> out = new ArrayList<>();
        emitMappingEntry(out, indent, safeKey(key), value);
        return out;
    }

    private static void emitMappingEntry(List<String> out, int indent, String key, JsonNode value) {
        String pad = " ".repeat(indent);
        if (value.isObject()) {
            List<String> names = fieldNames(value);
            if (names.isEmpty()) {
                out.add(pad + key + ": {}");
                return;
            }
            out.add(pad + key + ":");
            for (String name : names) emitMappingEntry(out, indent + 2, safeKey(name), value.get(name));
            return;
        }
        if (value.isArray()) {
            if (value.isEmpty()) {
                out.add(pad + key + ": []");
                return;
            }
            out.add(pad + key + ":");
            for (JsonNode item : value) emitSequenceItem(out, indent + 2, item);
            return;
        }
        out.add(pad + key + ": " + scalar(value));
    }

    private static void emitSequenceItem(List<String> out, int indent, JsonNode item) {
        String pad = " ".repeat(indent);
        if (item.isObject() && !item.isEmpty()) {
            out.add(pad + "-");
            for (String name : fieldNames(item)) emitMappingEntry(out, indent + 2, safeKey(name), item.get(name));
            return;
        }
        if (item.isArray() && !item.isEmpty()) {
            out.add(pad + "-");
            for (JsonNode sub : item) emitSequenceItem(out, indent + 2, sub);
            return;
        }
        out.add(pad + "- " + scalar(item));
    }

    private static String safeKey(String key) {
        return PLAIN_KEY.matcher(key).matches() ? key : quoteIfNeeded(key);
    }

    private static String quoteIfNeeded(String value) {
        if (value.isEmpty()) return "''";
        if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"")
                    .replace("\n", "\\n").replace("\r", "\\r") + "\"";
        }
        if (!needsQuoting(value)) return value;
        return "'" + value.replace("'", "''") + "'";
    }

    private static boolean needsQuoting(String value) {
        char first = value.charAt(0);
        if ("-?:,[]{}#&*!|>'\"%@` ".indexOf(first) >= 0) return true;
        if (Character.isWhitespace(value.charAt(value.length() - 1))) return true;
        if (value.matches("(?i:true|false|null|yes|no|on|off|~|nan|[+-]?(inf|\\.inf))")) return true;
        if (value.matches("[-+]?[0-9][0-9_]*([.][0-9]+)?([eE][-+]?[0-9]+)?")) return true;
        if (value.matches("[0-9]{1,4}[-:][0-9]{1,2}([-:][0-9]{1,2})?.*")) return true;
        if (value.contains(": ") || value.endsWith(":") || value.contains(" #")) return true;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ marker, backup, io

    /**
     * Reads the marker file; returns the trimmed meaningful lines (template hash, then the plugin
     * version that last wrote it) or null when absent.
     */
    private static String[] readMarker(Path marker) throws IOException {
        if (Files.notExists(marker)) return null;
        List<String> meaningful = new ArrayList<>();
        for (String line : Files.readAllLines(marker, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) meaningful.add(trimmed);
        }
        return meaningful.isEmpty() ? null : meaningful.toArray(String[]::new);
    }

    private static void writeMarker(Path marker, String hash, String version) throws IOException {
        String text = "# VoidAuth config migration marker: SHA-256 of the bundled config.yml template,\n"
                + "# then the plugin version that last wrote this file. Used to skip already\n"
                + "# applied migrations; deleting it only triggers one extra no-op comparison.\n"
                + hash + "\n" + version + "\n";
        writeAtomic(marker, text.getBytes(StandardCharsets.UTF_8));
    }

    private static String previousVersion(String[] recorded) {
        if (recorded == null || recorded.length < 2) return "unknown";
        return sanitizeVersion(recorded[1]);
    }

    private static String sanitizeVersion(String version) {
        if (version == null || version.isBlank()) return "unknown";
        return version.trim().replaceAll("[^A-Za-z0-9._-]", "-");
    }

    /** Copies the installed config.yml to a timestamped backup next to it. */
    private static Path backup(Path config, String fromVersion) throws IOException {
        String stamp = STAMP.format(LocalDateTime.now());
        Path folder = config.getParent();
        Path candidate = folder.resolve("config.yml.bak-" + fromVersion + "-" + stamp);
        for (int i = 1; Files.exists(candidate); i++) {
            candidate = folder.resolve("config.yml.bak-" + fromVersion + "-" + stamp + "-" + i);
        }
        Files.copy(config, candidate, StandardCopyOption.COPY_ATTRIBUTES);
        return candidate;
    }

    /** Writes through a temporary file so a failure never leaves a half-written target. */
    private static void writeAtomic(Path target, byte[] bytes) throws IOException {
        Path temp = target.resolveSibling(target.getFileName() + ".migrating-tmp");
        Files.write(temp, bytes);
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException unsupported) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
