package dev.voidauth.core

import dev.voidauth.core.VoidAuthAccountStore.IdentityKind
import java.nio.file.Path
import java.sql.DriverManager
import java.util.UUID
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VoidAuthNLoginSchemaTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `legacy importer accepts compact IDs from the nLogin schema without a premium flag`() {
        val offlineId = UUID.fromString("4de74a55-134c-32a6-b8e2-c35424fdcf66")
        val mojangId = UUID.fromString("a6a5e465-4444-4c2c-94ef-7f8004c369d1")
        val file = directory.resolve("nlogin.db")
        DriverManager.getConnection("jdbc:sqlite:$file").use { connection ->
            connection.createStatement().use { statement ->
                statement.execute("""
                    CREATE TABLE nlogin (ai INTEGER PRIMARY KEY, last_name VARCHAR(255) NOT NULL,
                    unique_id VARCHAR(32) UNIQUE, mojang_id VARCHAR(32) UNIQUE, bedrock_id VARCHAR(32) UNIQUE,
                    password VARCHAR(255), last_ip VARCHAR(60), last_seen TIMESTAMP, creation_date TIMESTAMP,
                    email VARCHAR(255), discord VARCHAR(255), settings TEXT)
                """.trimIndent())
            }
            connection.prepareStatement("""
                INSERT INTO nlogin(last_name, unique_id, mojang_id, password) VALUES (?, ?, ?, ?)
            """.trimIndent()).use { insert ->
                insert.setString(1, "OfflineFixture")
                insert.setString(2, offlineId.toString().replace("-", ""))
                insert.setString(3, null)
                insert.setString(4, "a".repeat(64))
                assertEquals(1, insert.executeUpdate())
                insert.setString(1, "PremiumFixture")
                insert.setString(2, null)
                insert.setString(3, mojangId.toString().replace("-", "").uppercase())
                assertEquals(1, insert.executeUpdate())
            }
        }

        VoidAuthAccountStore.sqlite(directory.resolve("target.db"), 1).use { target ->
            val result = VoidAuthLegacyImport(target, VoidAuthPasswordStorage())
                .run(VoidAuthLegacyImport.Source.NLOGIN, file)
            assertEquals(2, result.accountsImported())
            assertEquals(0, result.rowsSkipped())
            assertEquals(offlineId, target.findByName("OfflineFixture").orElseThrow().uuid())
            assertEquals(offlineId, target.resolveIdentity(IdentityKind.JAVA_OFFLINE,
                VoidAuthLegacyImport.offlineUuid("OfflineFixture")).orElseThrow())
            assertEquals(mojangId, target.resolveIdentity(IdentityKind.JAVA_PREMIUM, mojangId).orElseThrow())
        }
    }

    @Test
    fun `invalid UUID formats are still rejected`() {
        assertNull(VoidAuthLegacyImport.parseUuid("1-2-3-4-5"))
        assertNull(VoidAuthLegacyImport.parseUuid("f".repeat(31)))
        assertNull(VoidAuthLegacyImport.parseUuid("g".repeat(32)))
    }
}
