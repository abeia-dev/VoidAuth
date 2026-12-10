package dev.voidauth.core

import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * Builds a bounded Key URI (otpauth://totp/...) for authenticator enrollment.
 *
 * The issuer (server name) and the account label are always percent-encoded, and the
 * same encoded issuer is used in the path label and in the issuer query parameter, so
 * both parts of the URI stay coherent. The URI is kept short enough to fit a 128x128
 * in-game map.
 *
 * - The Key URI specification forbids ':' inside the issuer and account names
 *   themselves (the label separator may be ':' or '%3A', and a decoder may decode a
 *   '%3A' and read it back as the separator), so a literal ':' is deterministically
 *   replaced with '-' before encoding. The configured name stays recognizable, both
 *   parts of the URI keep the same value, and the change is reported in
 *   [Report.warnings] instead of being silent.
 * - A name whose encoded form would exceed the budget is truncated at a code-point
 *   boundary and marked with an ellipsis; both parts keep the same truncated value.
 * - Only values that cannot be represented safely (blank, control characters,
 *   invisible format characters, unpaired surrogates) fall back to [DEFAULT_ISSUER].
 *   That fallback is never silent: [Report.warnings] carries a safe, secret-free
 *   explanation that callers are expected to log.
 */
object VoidAuthTotpUri {
    const val DEFAULT_ISSUER = "VoidAuth"
    const val MAX_ENCODED_ISSUER = 120
    const val MAX_ENCODED_ACCOUNT = 64
    private const val HEX = "0123456789ABCDEF"
    private const val ELLIPSIS = '…'
    private const val COLON_REPLACEMENT = '-'

    /** Where a label value used in the URI came from. */
    enum class Source { CONFIGURED, SANITIZED, TRUNCATED, DEFAULT }

    /** The built URI, the decoded labels actually used, and safe warnings. */
    data class Report(
        val uri: String,
        val issuer: String,
        val issuerSource: Source,
        val account: String,
        val accountSource: Source,
        val warnings: List<String>
    )

    @JvmStatic
    fun create(serverName: String?, accountName: String?, accountId: UUID, secret: String): String =
        createReport(serverName, accountName, accountId, secret).uri

    @JvmStatic
    fun createReport(serverName: String?, accountName: String?, accountId: UUID, secret: String): Report {
        require(secret.matches(Regex("[A-Z2-7]{32}"))) { "Invalid authenticator secret" }
        val warnings = mutableListOf<String>()
        val issuer = label(serverName, MAX_ENCODED_ISSUER, "server-name", DEFAULT_ISSUER, warnings)
        val account = label(accountName, MAX_ENCODED_ACCOUNT, "account name", accountId.toString(), warnings)
        val uri = "otpauth://totp/${issuer.encoded}:${account.encoded}?secret=$secret" +
            "&issuer=${issuer.encoded}&algorithm=SHA1&digits=6&period=30"
        return Report(uri, issuer.decoded, issuer.source, account.decoded, account.source, warnings.toList())
    }

    private class Label(val encoded: String, val decoded: String, val source: Source)

    private fun label(
        value: String?,
        maxEncodedLength: Int,
        what: String,
        fallback: String,
        warnings: MutableList<String>
    ): Label {
        val text = value?.trim()
        if (text.isNullOrEmpty()) {
            if (value != null) {
                warnings.add("$what is blank; the 2FA QR label uses '$fallback'.")
            }
            return Label(encode(fallback), fallback, Source.DEFAULT)
        }
        var index = 0
        while (index < text.length) {
            val codePoint = text.codePointAt(index)
            val type = Character.getType(codePoint)
            if (Character.isISOControl(codePoint) || type == Character.FORMAT.toInt() ||
                type == Character.SURROGATE.toInt()
            ) {
                warnings.add("$what has characters an authenticator cannot display safely; " +
                    "the 2FA QR label uses '$fallback'.")
                return Label(encode(fallback), fallback, Source.DEFAULT)
            }
            index += Character.charCount(codePoint)
        }
        // The Key URI spec forbids ':' inside issuer/account names (a decoder may read
        // a decoded '%3A' back as the label separator), so replace it deterministically
        // instead of encoding it. Label and issuer parameter stay identical.
        var sanitized = text
        var source = Source.CONFIGURED
        if (sanitized.indexOf(':') >= 0) {
            sanitized = sanitized.replace(':', COLON_REPLACEMENT)
            source = Source.SANITIZED
            warnings.add("$what contains ':' which the Key URI format forbids inside the label; " +
                "it was replaced with '$COLON_REPLACEMENT' as '$sanitized'.")
        }
        val full = encode(sanitized)
        if (full.length <= maxEncodedLength) return Label(full, sanitized, source)
        // Too long for the QR map: truncate at a code-point boundary, keeping room for
        // the ellipsis marker so the cut stays visible and recognizable.
        val marker = encode(ELLIPSIS.toString())
        if (maxEncodedLength < marker.length) {
            warnings.add("$what is too long for the 2FA QR label; '$fallback' is used instead.")
            return Label(encode(fallback), fallback, Source.DEFAULT)
        }
        val budget = maxEncodedLength - marker.length
        val encoded = StringBuilder()
        val decoded = StringBuilder()
        var i = 0
        while (i < sanitized.length) {
            val codePoint = sanitized.codePointAt(i)
            val part = encode(Character.toString(codePoint))
            if (encoded.length + part.length > budget) break
            encoded.append(part)
            decoded.appendCodePoint(codePoint)
            i += Character.charCount(codePoint)
        }
        encoded.append(marker)
        decoded.append(ELLIPSIS)
        warnings.add("$what is too long for the 2FA QR label; it was shortened to " +
            "'$decoded' (the ellipsis marks the cut). Both parts of the label match.")
        return Label(encoded.toString(), decoded.toString(),
            if (source == Source.SANITIZED) Source.SANITIZED else Source.TRUNCATED)
    }

    /** Percent-encodes UTF-8, keeping only RFC 3986 unreserved characters literal. */
    private fun encode(text: String): String {
        val result = StringBuilder()
        for (byte in text.toByteArray(StandardCharsets.UTF_8)) {
            val n = byte.toInt() and 0xff
            if (n in 'A'.code..'Z'.code || n in 'a'.code..'z'.code ||
                n in '0'.code..'9'.code || n == '-'.code || n == '.'.code ||
                n == '_'.code || n == '~'.code
            ) {
                result.append(n.toChar())
            } else {
                result.append('%').append(HEX[n ushr 4]).append(HEX[n and 15])
            }
        }
        return result.toString()
    }
}
