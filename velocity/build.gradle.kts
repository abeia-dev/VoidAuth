import java.io.File

plugins {
    `java-library`
    id("com.gradleup.shadow") version "9.6.1"
}

repositories {
    maven("https://repo.papermc.io/repository/maven-public/")
}

dependencies {
    implementation(project(":core"))
    compileOnly("com.velocitypowered:velocity-api:4.3.2-SNAPSHOT")
    annotationProcessor("com.velocitypowered:velocity-api:4.3.2-SNAPSHOT")
}

tasks.withType<JavaCompile>().configureEach { options.release = 25 }

// Velocity's @Plugin annotation only accepts a compile-time constant, which left the
// runtime version (and the update checker) pinned at a hardcoded literal. Generate the
// constant from the Gradle project version so it can never drift again.
val generatePluginVersion = tasks.register("generatePluginVersion") {
    val version = project.version.toString()
    val outputDir = layout.buildDirectory.dir("generated/pluginVersion")
    inputs.property("version", version)
    outputs.dir(outputDir)
    doLast {
        val dir = File(outputDir.get().asFile, "dev/voidauth/velocity")
        dir.mkdirs()
        File(dir, "PluginVersion.java").writeText(
            "package dev.voidauth.velocity;\n\n"
                + "/** Generated from the Gradle project version; do not edit. */\n"
                + "final class PluginVersion {\n"
                + "    static final String VERSION = \"" + version + "\";\n"
                + "    private PluginVersion() { }\n"
                + "}\n")
    }
}

sourceSets {
    named("main") {
        java.srcDir(generatePluginVersion)
    }
}
tasks.compileJava { dependsOn(generatePluginVersion) }

tasks.shadowJar {
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    archiveFileName = "VoidAuthVelocity-${project.version}.jar"
    mergeServiceFiles()
    append("META-INF/LICENSE")
    append("META-INF/NOTICE")
    exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
    relocate("org.bouncycastle", "dev.voidauth.libs.bouncycastle")
    relocate("com.zaxxer.hikari", "dev.voidauth.libs.hikari")
    relocate("com.fasterxml.jackson", "dev.voidauth.libs.jackson")
}
