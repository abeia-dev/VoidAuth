package dev.voidauth.core

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.regex.Pattern

/**
 * Initial setup wizard. Guides the server owner through basic configuration when VoidAuth is
 * first installed: server name, language, identity mode, and login UI method (form or chat).
 *
 * <p>Security contract:</p>
 * <ul>
 *   <li>The wizard only runs for players with {@code voidauth.admin} or operator status, and only
 *       when the caller passes {@code identityProven = true}. An unverified nickname in offline
 *       mode is never trusted: every session is keyed by UUID, never by name, and [start] refuses
 *       to begin without proven identity.</li>
 *   <li>The wizard never grants operator status, permissions, or any account access. It writes
 *       only the four configuration keys it asked about into {@code config.yml}.</li>
 *   <li>Values that were explicitly pre-configured (anything different from the shipped template
 *       defaults) are never asked again and never overwritten at save time.</li>
 *   <li>Progress is persisted in {@code setup-state.properties} next to {@code config.yml}, so a
 *       restart mid-setup resumes where it stopped, and a finished setup is recognized as an
 *       existing install.</li>
 * </ul>
 *
 * <p>Players interact through clickable chat buttons; free text is only requested for the server
 * name, which has no fixed set of options.</p>
 */
class VoidAuthSetupWizard private constructor(
    val configFile: Path,
    private val allowFormMethod: Boolean = true
) {

    /** Step of the setup wizard. */
    enum class Step { WELCOME, SERVER_NAME, LANGUAGE, AUTH_MODE, AUTH_METHOD, COMPLETED }

    /** Player state within the wizard. */
    data class PlayerState(
        val step: Step,
        val serverName: String? = null,
        val language: String? = null,
        val authMode: String? = null,
        val authMethod: String? = null
    )

    private val stateFile: Path = configFile.resolveSibling("setup-state.properties")
    private val states = ConcurrentHashMap<UUID, PlayerState>()
    private val lock = Any()
    @Volatile private var finished: Boolean = false

    init {
        loadPersisted()
    }

    /** Current step for the player, or null when no setup session is active. */
    fun stepOf(uuid: UUID): Step? = states[uuid]?.step

    /** Reports whether a setup session is active for the player. */
    fun isActive(uuid: UUID): Boolean = states.containsKey(uuid)

    /** Reports whether setup was already completed (persisted across restarts). */
    fun isFinished(): Boolean = finished

    /**
     * Whether the login-method question (chat vs. dialog form) may be asked at all.
     * False on servers without the Dialog API (pre-1.21.6 Paper and non-Paper servers):
     * those always use chat, so the wizard never asks and never writes `form`.
     */
    fun allowsFormMethod(): Boolean = allowFormMethod

    /**
     * Starts (or resumes) a setup session for the player.
     *
     * @param identityProven whether the caller proved the player's identity (online mode or a
     *        verified premium session). When false the wizard refuses to start and returns null;
     *        an unverified offline nickname is never trusted.
     * @return the current step, [Step.COMPLETED] when there is nothing missing to configure, or
     *         null when the identity could not be proven.
     */
    fun start(uuid: UUID, identityProven: Boolean): Step? {
        if (!identityProven) return null
        synchronized(lock) {
            if (finished) return Step.COMPLETED
            states[uuid]?.let { return it.step }
            val firstMissing = missingSteps(PlayerState(Step.WELCOME)).firstOrNull()
            if (firstMissing == null) {
                markFinished()
                return Step.COMPLETED
            }
            states[uuid] = PlayerState(Step.WELCOME)
            try {
                persist()
            } catch (ex: Exception) {
                states.remove(uuid)
                throw ex
            }
            return Step.WELCOME
        }
    }

    /** Cancels the setup session for the player. The persisted finished flag is kept. */
    fun cancel(uuid: UUID) {
        synchronized(lock) {
            val previous = states.remove(uuid)
            try {
                persist()
            } catch (ex: Exception) {
                if (previous != null) states[uuid] = previous
                throw ex
            }
        }
    }

    /**
     * Processes the player's response and returns the next step, [Step.COMPLETED] when the setup
     * is done, or null if the response is invalid for the current step.
     */
    fun advance(uuid: UUID, response: String): Step? {
        synchronized(lock) {
            val state = states[uuid] ?: return null
            val next = when (state.step) {
                Step.WELCOME -> {
                    if (!response.equals("start", ignoreCase = true)) return null
                    transition(state, null)
                }
                Step.SERVER_NAME -> {
                    val name = response.trim()
                    if (!SERVER_NAME_PATTERN.matcher(name).matches()) return null
                    transition(state, serverName = name)
                }
                Step.LANGUAGE -> {
                    val lang = VoidAuthI18n.LANGUAGES.firstOrNull { it.equals(response.trim(), ignoreCase = true) }
                        ?: return null
                    transition(state, language = lang)
                }
                Step.AUTH_MODE -> {
                    val mode = response.trim().uppercase()
                    if (mode !in IDENTITY_MODES) return null
                    transition(state, authMode = mode)
                }
                Step.AUTH_METHOD -> {
                    val method = response.trim().lowercase()
                    if (method !in UI_METHODS) return null
                    transition(state, authMethod = method)
                }
                Step.COMPLETED -> null
            } ?: return null
            try {
                if (next.step == Step.COMPLETED) {
                    saveConfig(next)
                    finished = true
                }
                states[uuid] = next
                persist()
            } catch (ex: Exception) {
                states[uuid] = state
                finished = false
                throw ex
            }
            return next.step
        }
    }

    /** Returns the completed state, or null if setup has not been finished. */
    fun completedState(uuid: UUID): PlayerState? = states[uuid]?.takeIf { it.step == Step.COMPLETED }

    /** Steps that still need an answer: not answered yet and not explicitly pre-configured. */
    private fun missingSteps(state: PlayerState): List<Step> {
        val missing = mutableListOf<Step>()
        if (state.serverName == null && isDefaultOrAbsent(SERVER_NAME_LINE, DEFAULT_SERVER_NAME)) missing += Step.SERVER_NAME
        if (state.language == null && isDefaultOrAbsent(LANGUAGE_LINE, DEFAULT_LANGUAGE)) missing += Step.LANGUAGE
        if (state.authMode == null && isDefaultOrAbsent(IDENTITY_MODE_LINE, DEFAULT_IDENTITY_MODE)) missing += Step.AUTH_MODE
        if (allowFormMethod && state.authMethod == null && isDefaultOrAbsent(AUTH_METHOD_LINE, DEFAULT_AUTH_METHOD)) missing += Step.AUTH_METHOD
        return missing
    }

    /** Computes the next state after answering the current step; null means the answer was rejected. */
    private fun transition(state: PlayerState, serverName: String? = null, language: String? = null,
                           authMode: String? = null, authMethod: String? = null): PlayerState? {
        val updated = state.copy(
            serverName = serverName ?: state.serverName,
            language = language ?: state.language,
            authMode = authMode ?: state.authMode,
            authMethod = authMethod ?: state.authMethod
        )
        val next = missingSteps(updated).firstOrNull()
        return if (next == null) updated.copy(step = Step.COMPLETED) else updated.copy(step = next)
    }

    // ---------------------------------------------------------
    // config.yml reading / surgical writing
    // ---------------------------------------------------------

    /** Current raw value of a config line, or null when the line is absent. */
    private fun currentValue(line: Pattern): String? {
        if (!Files.isRegularFile(configFile)) return null
        for (raw in Files.readAllLines(configFile, StandardCharsets.UTF_8)) {
            val matcher = line.matcher(raw)
            if (matcher.matches()) return matcher.group(1).trim()
        }
        return null
    }

    /** True when the key is absent or still holds the shipped template default. */
    private fun isDefaultOrAbsent(line: Pattern, default: String): Boolean {
        val value = currentValue(line) ?: return true
        return value.equals(default, ignoreCase = true)
    }

    /**
     * Writes the answered values into {@code config.yml} with a line-level replacement that keeps
     * every comment and all other lines untouched. A key is only written when it is still absent
     * or holds the template default, so an explicitly pre-configured value is never overwritten.
     */
    private fun saveConfig(state: PlayerState) {
        check(Files.isRegularFile(configFile)) { "Setup configuration file is unavailable" }
        var content = Files.readString(configFile, StandardCharsets.UTF_8)
        state.serverName?.let {
            if (isDefaultOrAbsent(SERVER_NAME_LINE, DEFAULT_SERVER_NAME))
                content = replaceLine(content, SERVER_NAME_LINE, "server-name: $it")
        }
        state.language?.let {
            if (isDefaultOrAbsent(LANGUAGE_LINE, DEFAULT_LANGUAGE))
                content = replaceLine(content, LANGUAGE_LINE, "language: $it")
        }
        state.authMode?.let {
            if (isDefaultOrAbsent(IDENTITY_MODE_LINE, DEFAULT_IDENTITY_MODE))
                content = replaceLine(content, IDENTITY_MODE_LINE, "  identity-mode: $it")
        }
        state.authMethod?.let {
            if (isDefaultOrAbsent(AUTH_METHOD_LINE, DEFAULT_AUTH_METHOD))
                content = ensureAuthMethod(content, it)
        }
        Files.writeString(configFile, content, StandardCharsets.UTF_8)
    }

    private fun replaceLine(content: String, line: Pattern, replacement: String): String {
        val matcher = line.matcher(content)
        return if (matcher.find()) {
            StringBuilder(content).replace(matcher.start(), matcher.end(), replacement).toString()
        } else content + (if (content.endsWith("\n")) "" else "\n") + replacement + "\n"
    }

    private fun ensureAuthMethod(content: String, value: String): String {
        if (AUTH_METHOD_LINE.matcher(content).find()) return replaceLine(content, AUTH_METHOD_LINE, "  auth-method: $value")
        val identity = IDENTITY_MODE_LINE.matcher(content)
        return if (identity.find()) {
            val at = identity.end()
            content.substring(0, at) + "\n  auth-method: $value" + content.substring(at)
        } else {
            content + (if (content.endsWith("\n")) "" else "\n") + "authentication:\n  auth-method: $value\n"
        }
    }

    // ---------------------------------------------------------
    // persistence
    // ---------------------------------------------------------

    private fun persist() {
        val props = Properties()
        props.setProperty("finished", finished.toString())
        for ((uuid, state) in states) {
            val base = uuid.toString()
            props.setProperty("$base.step", state.step.name)
            state.serverName?.let { props.setProperty("$base.server-name", it) }
            state.language?.let { props.setProperty("$base.language", it) }
            state.authMode?.let { props.setProperty("$base.auth-mode", it) }
            state.authMethod?.let { props.setProperty("$base.auth-method", it) }
        }
        val tmp = stateFile.resolveSibling("setup-state.properties.tmp")
        Files.newOutputStream(tmp).use { props.store(it, "VoidAuth setup wizard progress") }
        Files.move(tmp, stateFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
    }

    private fun loadPersisted() {
        if (!Files.isRegularFile(stateFile)) return
        try {
            val props = Properties()
            Files.newInputStream(stateFile).use { props.load(it) }
            finished = props.getProperty("finished") == "true"
            for (key in props.stringPropertyNames()) {
                if (!key.endsWith(".step")) continue
                val uuid = runCatching { UUID.fromString(key.removeSuffix(".step")) }.getOrNull() ?: continue
                val step = runCatching { Step.valueOf(props.getProperty(key)) }.getOrNull() ?: continue
                if (step == Step.COMPLETED) continue
                val base = uuid.toString()
                states[uuid] = PlayerState(
                    step,
                    props.getProperty("$base.server-name"),
                    props.getProperty("$base.language"),
                    props.getProperty("$base.auth-mode"),
                    props.getProperty("$base.auth-method")
                )
            }
        } catch (ex: Exception) {
            System.getLogger("VoidAuth").log(System.Logger.Level.WARNING,
                "Could not read setup wizard progress: $ex")
        }
    }

    private fun markFinished() {
        finished = true
        try {
            persist()
        } catch (ex: Exception) {
            finished = false
            throw ex
        }
    }

    companion object {
        private val SERVER_NAME_PATTERN = Pattern.compile("^[A-Za-z0-9 _-]{3,32}$")
        private val SERVER_NAME_LINE = Pattern.compile("(?m)^server-name:\\s*(.*)$")
        private val LANGUAGE_LINE = Pattern.compile("(?m)^language:\\s*(.*)$")
        private val IDENTITY_MODE_LINE = Pattern.compile("(?m)^  identity-mode:\\s*(.*)$")
        private val AUTH_METHOD_LINE = Pattern.compile("(?m)^  auth-method:\\s*(.*)$")

        /** Shipped template defaults: a value equal to the default counts as "not configured yet". */
        const val DEFAULT_SERVER_NAME = "VoidAuth"
        const val DEFAULT_LANGUAGE = "pt-BR"
        const val DEFAULT_IDENTITY_MODE = "AUTO"
        const val DEFAULT_AUTH_METHOD = "chat"

        private val IDENTITY_MODES = setOf("AUTO", "OFFLINE_ONLY", "ONLINE", "ONLINE_ONLY", "PROXY", "MIXED")
        private val UI_METHODS = setOf("form", "chat")

        /** Creates a setup wizard for the given config file path. */
        @JvmStatic
        fun create(configFile: Path): VoidAuthSetupWizard = VoidAuthSetupWizard(configFile)

        /** Creates a wizard; pass [allowFormMethod] = false where dialogs are unavailable. */
        @JvmStatic
        fun create(configFile: Path, allowFormMethod: Boolean): VoidAuthSetupWizard =
            VoidAuthSetupWizard(configFile, allowFormMethod)

        /**
         * True when {@code authentication.auth-method} is set to {@code chat}; anything else
         * (including an absent file) keeps the pre-join form. Read live so a finished setup
         * applies on the next connection without a restart. Fail-safe: an unreadable config is
         * logged and keeps the form-based default.
         */
        @JvmStatic
        fun usesChat(configFile: Path): Boolean = try {
            VoidAuthUiMode.load(configFile) == VoidAuthUiMode.CHAT
        } catch (ex: Exception) {
            System.getLogger("VoidAuth").log(System.Logger.Level.WARNING,
                "Could not read the login UI method: $ex")
            false
        }
    }
}
