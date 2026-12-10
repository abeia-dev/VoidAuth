package dev.voidauth.core

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.util.Locale

/**
 * Platform bits needed to stage an update.
 *
 * @property module platform module, used for the asset name and the release URL
 * @property dataFolder folder that holds `update-authorized.txt`
 * @property targetFolder folder that receives the downloaded jar
 * @property currentJar jar currently in use; `null` means the platform has no update-folder
 *           staging (Fabric and Velocity), so the administrator swaps the jar by hand
 * @property currentVersion version currently running
 */
data class VoidAuthUpdateTarget(
    val module: VoidAuthUpdateChecker.Module,
    val dataFolder: Path,
    val targetFolder: Path,
    val currentJar: Path?,
    val currentVersion: String
)

/**
 * The actions behind `/voidauth update`, shared by Paper, Fabric and Velocity.
 *
 * The update manager owns the background checks; this class owns the command. It exists because
 * the individual steps (`download`, `authorize`, `apply`) are not what an administrator wants:
 * they are implementation names that leak the internals and force the owner to guess the order.
 * Here:
 *
 * - [confirm] runs the whole chain in one go: check, download with SHA-256 verification, owner
 *   authorization and staging. It stops at the first failure and reports which step failed.
 * - [status] always tells which mode is active and which command to run next, so the answer to
 *   "it said there is an update and then nothing happened" is never ambiguous.
 * - [help] lists every option with a one-line description.
 * - [unknown] refuses an invalid option and lists the valid ones instead of silently repeating
 *   the status, which is what made `/voidauth update confirm` look broken.
 *
 * The jar in use is never overwritten, moved or deleted: applying always requires a restart.
 */
class VoidAuthUpdateActions(
    private val checker: VoidAuthUpdateChecker,
    private val target: VoidAuthUpdateTarget,
    private val config: VoidAuthUpdateConfig.Holder,
    private val console: VoidAuthMessageResolver,
    private val clock: Clock
) {

    /** Options accepted by the command, in the order the help lists them. */
    val options: List<String> = listOf("status", "confirm", "download", "authorize", "revoke", "apply", "help")

    /** Runs one option; an unknown name is refused with the list of valid options. */
    fun run(option: String): VoidAuthUpdateManager.CommandResult {
        val normalized = option.trim().lowercase(Locale.ROOT)
        return when (normalized) {
            "", "status" -> status()
            "confirm" -> confirm()
            "download" -> download()
            "authorize" -> authorize()
            "revoke" -> revoke()
            "apply" -> apply()
            "help" -> help()
            else -> unknown(option)
        }
    }

    /** Installed version, available version, active mode and the next command to run. */
    fun status(): VoidAuthUpdateManager.CommandResult {
        val result = check()
        val lines = mutableListOf<String>()
        lines += console.resolve("console.update.status-installed",
            mapOf("version" to target.currentVersion), "Installed version: {version}")
        when (result.status()) {
            VoidAuthUpdateChecker.UpdateStatus.UPDATE_AVAILABLE -> {
                lines += console.resolve("console.update.status-available",
                    mapOf("version" to result.info().version(), "url" to result.info().releaseUrl()),
                    "Update available: {version} ({url})")
                lines += nextStepLine()
            }
            VoidAuthUpdateChecker.UpdateStatus.UP_TO_DATE -> {
                lines += console.resolve("console.update.status-up-to-date", "VoidAuth is up to date.")
                lines += console.resolve("console.update.next-step-none",
                    "Nothing to do: the installed version is already the newest one.")
            }
            else -> {
                lines += console.resolve("console.update.status-failed",
                    mapOf("detail" to result.detail(), "version" to target.currentVersion),
                    "Update check failed: {detail} (running {version})")
            }
        }
        lines += modeLine()
        return VoidAuthUpdateManager.CommandResult(result.status() != VoidAuthUpdateChecker.UpdateStatus.CHECK_FAILED, lines)
    }

    /**
     * Checks, downloads (SHA-256 verified), records the owner authorization and stages the new
     * jar for the next restart. The owner's own command is the authorization, so no second
     * confirmation is asked. Any failure stops the chain and is reported as such.
     */
    fun confirm(): VoidAuthUpdateManager.CommandResult {
        val result = check()
        val lines = mutableListOf<String>()
        if (!result.updateAvailable()) {
            if (result.status() == VoidAuthUpdateChecker.UpdateStatus.UP_TO_DATE) {
                lines += console.resolve("console.update.next-step-none",
                    "Nothing to do: the installed version is already the newest one.")
                return VoidAuthUpdateManager.CommandResult(false, lines)
            }
            lines += console.resolve("console.update.status-failed",
                mapOf("detail" to result.detail(), "version" to target.currentVersion),
                "Update check failed: {detail} (running {version})")
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        val info = result.info()
        lines += console.resolve("console.update.confirm-downloading",
            mapOf("version" to info.version()), "Downloading {version} and verifying the SHA-256...")
        val jar = try {
            verifiedJar(info)
        } catch (ex: Exception) {
            lines += failure(ex)
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        try {
            VoidAuthUpdateAuthorization.grant(target.dataFolder, info.version(), clock)
            lines += console.resolve("console.update.confirm-authorized",
                mapOf("version" to info.version()), "Owner authorization recorded for {version}.")
        } catch (ex: IOException) {
            lines += failure(ex)
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        val currentJar = target.currentJar
        if (currentJar == null) {
            lines += console.resolve("console.update.confirm-manual",
                mapOf("version" to info.version(),
                    "asset" to target.module.assetName(target.currentVersion),
                    "folder" to target.targetFolder.toString()),
                "Update {version} is ready; replace {asset} in {folder} and restart the server.")
            return VoidAuthUpdateManager.CommandResult(true, lines)
        }
        return try {
            val staged = VoidAuthUpdateApplier.stage(jar, currentJar)
            lines += console.resolve("console.update.confirm-staged",
                mapOf("version" to info.version()), "Update {version} is ready; restart the server to apply it.")
            lines += VoidAuthUpdateApplier.instructions(staged, currentJar, console)
            VoidAuthUpdateManager.CommandResult(true, lines)
        } catch (ex: IOException) {
            lines += failure(ex)
            VoidAuthUpdateManager.CommandResult(false, lines)
        }
    }

    /** Downloads the new jar and verifies its SHA-256 without staging it. */
    fun download(): VoidAuthUpdateManager.CommandResult {
        val result = check()
        val lines = mutableListOf<String>()
        if (!result.updateAvailable()) {
            lines += console.resolve("console.update.download-none",
                mapOf("status" to result.status().name, "detail" to result.detail()),
                "No update available to download ({status}: {detail}).")
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        val info = result.info()
        return try {
            val jar = verifiedJar(info)
            lines += console.resolve("console.update.downloaded",
                mapOf("asset" to info.assetName(), "path" to jar.toString()),
                "Downloaded {asset} to {path} (sha256 verified).")
            lines += console.resolve("console.update.download-restart",
                "Restart the server to apply; the jar in use was not modified.")
            lines += console.resolve("console.update.download-apply-hint",
                "Run '/voidauth update apply' to stage it into the update folder for the next restart.")
            VoidAuthUpdateManager.CommandResult(true, lines)
        } catch (ex: Exception) {
            lines += console.resolve("console.update.download-refused",
                mapOf("error" to (ex.message ?: ex.toString())), "Download refused: {error}")
            VoidAuthUpdateManager.CommandResult(false, lines)
        }
    }

    /** Records the owner authorization for the available version. */
    fun authorize(): VoidAuthUpdateManager.CommandResult {
        val result = check()
        val lines = mutableListOf<String>()
        if (!result.updateAvailable()) {
            lines += console.resolve("console.update.authorize-none",
                mapOf("status" to result.status().name, "detail" to result.detail()),
                "No update available; nothing to authorize ({status}: {detail}).")
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        return try {
            val grant = VoidAuthUpdateAuthorization.grant(target.dataFolder, result.info().version(), clock)
            lines += console.resolve("console.update.authorized",
                mapOf("version" to grant.targetVersion(),
                    "file" to VoidAuthUpdateAuthorization.FILE_NAME,
                    "time" to grant.authorizedAt().toString()),
                "Automatic updates authorized for VoidAuth {version} (recorded in {file} at {time}).")
            lines += console.resolve("console.update.authorized-hint",
                "With atualizacao.modo=BAIXAR the plugin will now download/stage updates automatically"
                    + " on restart checks.")
            VoidAuthUpdateManager.CommandResult(true, lines)
        } catch (ex: IOException) {
            lines += console.resolve("console.update.authorize-failed",
                mapOf("error" to (ex.message ?: ex.toString())), "Could not record the authorization: {error}")
            VoidAuthUpdateManager.CommandResult(false, lines)
        }
    }

    /** Removes the recorded owner authorization. */
    fun revoke(): VoidAuthUpdateManager.CommandResult {
        return try {
            val removed = VoidAuthUpdateAuthorization.revoke(target.dataFolder)
            VoidAuthUpdateManager.CommandResult(true, listOf(console.resolve(
                if (removed) "console.update.revoked" else "console.update.revoke-none",
                if (removed) "Update authorization removed; only console notices remain."
                else "No update authorization was present.")))
        } catch (ex: IOException) {
            VoidAuthUpdateManager.CommandResult(false, listOf(console.resolve("console.update.revoke-failed",
                mapOf("error" to (ex.message ?: ex.toString())), "Could not remove the authorization: {error}")))
        }
    }

    /**
     * Stages an already downloaded and verified jar for the next restart. Without the recorded
     * authorization or without a downloaded jar it explains which step is missing instead of
     * failing with a bare error.
     */
    fun apply(): VoidAuthUpdateManager.CommandResult {
        val lines = mutableListOf<String>()
        val grant = VoidAuthUpdateAuthorization.load(target.dataFolder)
        if (grant.isEmpty()) {
            lines += console.resolve("console.update.apply-not-authorized",
                "Not authorized: run '/voidauth update authorize' first.")
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        val jar = downloadedJar(grant.get().targetVersion())
        if (jar == null) {
            lines += console.resolve("console.update.apply-nothing-downloaded",
                "Nothing downloaded yet: run '/voidauth update download' first.")
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        try {
            val result = check()
            if (!result.updateAvailable() || result.info().version() != grant.get().targetVersion()) {
                throw IOException("Cannot verify the authorized version against the current release")
            }
            VoidAuthUpdateIntegrity.verify(jar, result.info())
        } catch (ex: Exception) {
            lines += failure(ex)
            return VoidAuthUpdateManager.CommandResult(false, lines)
        }
        val currentJar = target.currentJar
        if (currentJar == null) {
            lines += console.resolve("console.update.apply-manual-ready",
                mapOf("path" to jar.toString()), "Verified jar ready at {path}.")
            lines += console.resolve("console.update.apply-manual-steps",
                mapOf("asset" to target.module.assetName(target.currentVersion),
                    "folder" to target.targetFolder.toString()),
                "Stop the server, remove the old {asset} from {folder}, and restart with the new jar in place.")
            return VoidAuthUpdateManager.CommandResult(true, lines)
        }
        return try {
            val staged = VoidAuthUpdateApplier.stage(jar, currentJar)
            lines += console.resolve("console.update.staged-line",
                mapOf("file" to jar.getFileName().toString(), "path" to staged.toString()),
                "Staged {file} as {path} (sha256 was verified at download).")
            lines += VoidAuthUpdateApplier.instructions(staged, currentJar, console)
            VoidAuthUpdateManager.CommandResult(true, lines)
        } catch (ex: IOException) {
            lines += console.resolve("console.update.apply-failed",
                mapOf("error" to (ex.message ?: ex.toString()), "path" to jar.toString()),
                "Could not stage the update: {error} (verified jar kept at {path}).")
            VoidAuthUpdateManager.CommandResult(false, lines)
        }
    }

    /** Every option with a one-line description. */
    fun help(): VoidAuthUpdateManager.CommandResult {
        val lines = mutableListOf<String>()
        lines += console.resolve("console.update.help-header", "Update options:")
        lines += console.resolve("console.update.help-status",
            "status - checks GitHub and shows the installed and available versions")
        lines += console.resolve("console.update.help-confirm",
            "confirm - downloads, verifies and stages the new version now")
        lines += console.resolve("console.update.help-download",
            "download - downloads and verifies the new version without staging it")
        lines += console.resolve("console.update.help-authorize",
            "authorize - allows automatic downloads in BAIXAR mode")
        lines += console.resolve("console.update.help-revoke",
            "revoke - removes that authorization")
        lines += console.resolve("console.update.help-apply",
            "apply - stages the downloaded version for the next restart")
        return VoidAuthUpdateManager.CommandResult(true, lines)
    }

    /** Refuses an invalid option and lists the valid ones. */
    fun unknown(option: String): VoidAuthUpdateManager.CommandResult {
        return VoidAuthUpdateManager.CommandResult(false, listOf(console.resolve(
            "console.update.unknown-option",
            mapOf("option" to option, "options" to options.joinToString(", ")),
            "Unknown update option \"{option}\". Valid options: {options}")))
    }

    private fun check(): VoidAuthUpdateChecker.CheckResult {
        if (!config.current().enabled) {
            return VoidAuthUpdateChecker.CheckResult.failed(console.resolve(
                "console.update.disabled-detail", "update checks are disabled (atualizacao.habilitado=false)"))
        }
        return checker.checkNow(target.currentVersion, target.module)
    }

    /** The active mode, spelled out so the owner knows what the server will do on its own. */
    private fun modeLine(): String {
        val mode = config.current().mode()
        val label = when (mode) {
            VoidAuthUpdateConfig.Mode.AVISAR -> console.resolve("console.update.mode-avisar",
                "AVISAR (console notice only)")
            VoidAuthUpdateConfig.Mode.BAIXAR -> console.resolve("console.update.mode-baixar",
                "BAIXAR (download after the owner authorizes)")
            VoidAuthUpdateConfig.Mode.ATUALIZAR -> console.resolve("console.update.mode-atualizar",
                "ATUALIZAR (download and stage on every check)")
        }
        return console.resolve("console.update.mode", mapOf("mode" to label), "Update mode: {mode}")
    }

    private fun nextStepLine(): String {
        return console.resolve("console.update.next-step", mapOf("command" to CONFIRM_COMMAND),
            "Next step: {command}")
    }

    /** Returns the jar after verification against the current release metadata. */
    private fun verifiedJar(info: VoidAuthUpdateChecker.UpdateInfo): Path {
        val existing = downloadedJar(info.version())
        if (existing != null) {
            VoidAuthUpdateIntegrity.verify(existing, info)
            return existing
        }
        return checker.download(info, target.targetFolder)
    }

    private fun downloadedJar(version: String): Path? {
        val candidate = target.targetFolder.resolve(target.module.assetName(version))
        return if (Files.isRegularFile(candidate)) candidate else null
    }

    private fun failure(ex: Exception): String {
        return console.resolve("console.update.confirm-failed",
            mapOf("error" to (ex.message ?: ex.toString())), "The update could not be completed: {error}")
    }

    companion object {
        /** The command that performs the whole update chain. */
        const val CONFIRM_COMMAND = "/voidauth update confirm"
    }
}
