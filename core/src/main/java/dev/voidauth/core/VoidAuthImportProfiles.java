package dev.voidauth.core;

import java.util.List;
import java.util.Map;

/**
 * Built-in import profiles for the public schemas of well-known authentication plugins, pinned
 * to the public revisions audited on 2026-12-08 (see
 * {@code .verify/auditoria-universal-nova/IMPORTACAO-UNIVERSAL.md}). A profile describes a
 * schema; support is only claimed after tests against fixtures of that exact revision pass.
 *
 * <p>None of these profiles allows plaintext or unregistered accounts by default: a credential
 * column that is empty or unrecognized quarantines the row instead of inventing a password or
 * leaving the account registrable.</p>
 */
public final class VoidAuthImportProfiles {

    private VoidAuthImportProfiles() { }

    /** AuthMe `authme` table (AuthMeReloaded 56e9a66b public schema). */
    public static VoidAuthImportProfile authme() {
        return new VoidAuthImportProfile(
                "authme", 1, "authme",
                List.of("realname", "username", "name"),
                List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null,
                List.of("regdate", "lastlogin"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /** OpeNLogin `openlogin` table (OpeNLogin bb80152b: realname/password/address/lastlogin/regdate). */
    public static VoidAuthImportProfile openlogin() {
        return new VoidAuthImportProfile(
                "openlogin", 1, "openlogin",
                List.of("realname", "name"),
                List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null,
                List.of("regdate", "lastlogin"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /** nLogin `nlogin` table (configurable table name; flags plus Mojang UUID mark premium rows). */
    public static VoidAuthImportProfile nlogin() {
        return nlogin("nlogin");
    }

    public static VoidAuthImportProfile nlogin(String table) {
        return new VoidAuthImportProfile(
                "nlogin", 1, table,
                List.of("last_name", "realname", "name", "username"),
                List.of("password", "pass"), null, null, Map.of(), Map.of(),
                List.of("unique_id", "uuid"),
                List.of("mojang_id", "premium_uuid"),
                null, "premium",
                List.of("creation_date", "last_seen", "regdate"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /**
     * FastLogin `premium` table (FastLogin 94861387): only verified premium UUIDs and names;
     * the password of the associated auth plugin lives in a different store, so imported rows
     * are intentionally unregistered.
     */
    public static VoidAuthImportProfile fastlogin() {
        return new VoidAuthImportProfile(
                "fastlogin", 1, "premium",
                List.of("name", "username", "realname"),
                List.of(), null, null, Map.of(), Map.of(),
                List.of("uuid", "unique_id"),
                List.of("uuid", "unique_id", "mojang_id"),
                null, "premium",
                List.of("lastlogin", "last_seen", "regdate", "created_at"),
                false, true, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /**
     * LibreLogin real schema (LibreLogin 5cae5bd0): {@code librepremium_data} with per-account
     * {@code algo}, {@code salt} and {@code hashed_password}. Only algorithm identifiers that
     * AuthMe's public converter documentation maps are accepted; anything else is quarantined
     * rather than guessed.
     */
    public static VoidAuthImportProfile librelogin() {
        return new VoidAuthImportProfile(
                "librelogin", 1, "librepremium_data",
                List.of("last_nickname", "realname", "name"),
                List.of("hashed_password", "password", "hash"),
                "salt", "algo",
                Map.of(
                        "BCrypt-2A", VoidAuthHashFormat.BCRYPT,
                        "BCRYPT", VoidAuthHashFormat.BCRYPT,
                        "Argon2-ID", VoidAuthHashFormat.ARGON2ID,
                        "Argon-2ID", VoidAuthHashFormat.ARGON2ID,
                        "SHA-256", VoidAuthHashFormat.SHA256,
                        "SHA-512", VoidAuthHashFormat.SHA512),
                Map.of(),
                List.of("uuid"),
                List.of("premium_uuid"),
                null, null,
                List.of("regdate", "lastlogin", "created_at"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /** LimboAuth `AUTH` model (LimboAuth bc8ebd92): bcrypt in HASH; TOTP is not migrated. */
    public static VoidAuthImportProfile limboauth() {
        return new VoidAuthImportProfile(
                "limboauth", 1, "AUTH",
                List.of("nickname", "NICKNAME"),
                List.of("HASH", "hash"), null, null, Map.of(), Map.of(),
                List.of("uuid", "UUID"),
                List.of("premiumuuid", "PREMIUMUUID"),
                null, null,
                List.of("regdate", "REGDATE"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /** LoginSecurity `ls_players` (LoginSecurity 2fd18955): integer algorithm IDs, uuid_mode. */
    public static VoidAuthImportProfile loginsecurity() {
        return new VoidAuthImportProfile(
                "loginsecurity", 1, "ls_players",
                List.of("last_name"),
                List.of("password"), null, "hashing_algorithm", Map.of(),
                Map.of(
                        7, VoidAuthHashFormat.BCRYPT,       // BCRYPT (only active ID)
                        10, VoidAuthHashFormat.AUTHME_SHA256, // xAuth_Authme_SHA256
                        11, VoidAuthHashFormat.UNKNOWN,     // xAuth_DEFAULT (unsupported)
                        15, VoidAuthHashFormat.UNKNOWN,     // xAuth_WHIRLPOOL (unsupported)
                        30, VoidAuthHashFormat.AUTHME_SHA256), // AuthMe_SHA256
                List.of("unique_user_id"),
                List.of(), null, null,
                List.of("registration_date", "last_login"),
                false, false, VoidAuthImportProfile.DEFAULT_MAX_ROWS);
    }

    /** All built-in profiles by id. */
    public static Map<String, VoidAuthImportProfile> builtins() {
        return Map.of(
                "authme", authme(),
                "openlogin", openlogin(),
                "nlogin", nlogin(),
                "fastlogin", fastlogin(),
                "librelogin", librelogin(),
                "limboauth", limboauth(),
                "loginsecurity", loginsecurity());
    }

    /** Looks up a built-in profile by id; empty when unknown (caller must supply a custom profile). */
    public static java.util.Optional<VoidAuthImportProfile> builtin(String id) {
        return id == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(builtins().get(id.toLowerCase(java.util.Locale.ROOT)));
    }
}
