package dev.voidauth.core

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Revalidates existing update artifacts against the release currently being applied. */
object VoidAuthUpdateIntegrity {
    @JvmStatic
    @Throws(IOException::class)
    fun verify(jar: Path, info: VoidAuthUpdateChecker.UpdateInfo) {
        val expected = info.sha256()
        if (expected == null || !expected.matches(Regex("[0-9a-fA-F]{64}"))) {
            throw IOException("Release metadata has no valid SHA-256 digest")
        }
        if (info.size() > 0 && Files.size(jar) != info.size()) {
            throw IOException("Downloaded update size does not match release metadata")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(jar).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        if (!HexFormat.of().formatHex(digest.digest()).equals(expected, ignoreCase = true)) {
            throw IOException("Downloaded update SHA-256 does not match release metadata")
        }
    }
}
