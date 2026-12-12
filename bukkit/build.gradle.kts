plugins {
    `java-library`
    id("com.gradleup.shadow") version "9.6.1"
    id("org.jetbrains.kotlin.jvm")
}

import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar
import org.gradle.api.tasks.SourceSet

repositories {
    maven("https://repo.papermc.io/repository/maven-public/")
    maven("https://repo.codemc.io/repository/maven-releases/")
}

dependencies {
    implementation(project(":core"))
    implementation("com.github.retrooper:packetevents-spigot:2.15.0")
    compileOnly("io.papermc.paper:paper-api:26.4.build.61-alpha")
    compileOnly("org.apache.logging.log4j:log4j-core:2.26.0")
}

tasks.withType<JavaCompile>().configureEach { options.release = 25 }
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
    }
}
val pluginVersion = project.version.toString()
tasks.processResources {
    inputs.property("pluginVersion", pluginVersion)
    filesMatching("plugin.yml") { expand("version" to pluginVersion) }
}
tasks.shadowJar {
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    filesMatching(listOf("plugin.yml", "paper-plugin.yml")) {
        duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    }
    mergeServiceFiles()
    append("META-INF/LICENSE")
    append("META-INF/NOTICE")
    exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
    archiveFileName = "VoidAuth-${project.version}.jar"
    relocate("com.github.retrooper.packetevents", "dev.voidauth.libs.packetevents.api")
    relocate("io.github.retrooper.packetevents", "dev.voidauth.libs.packetevents.impl")
    relocate("org.bouncycastle", "dev.voidauth.libs.bouncycastle")
    relocate("com.zaxxer.hikari", "dev.voidauth.libs.hikari")
    relocate("com.fasterxml.jackson", "dev.voidauth.libs.jackson")
    relocate("com.google.zxing", "dev.voidauth.libs.zxing")
}

// Spigot/CraftBukkit variant: same plugin code, but the Paper-only classes (dialog
// listeners, pre-join dialog, Paper waiting world) are excluded and Adventure is
// bundled relocated with adventure-platform-bukkit so chat/titles render there.
// The main plugin class only touches those classes reflectively or via loaded-on-Paper
// delegators, so it still links on Spigot.
val spigotAdventure = configurations.create("spigotAdventure")
dependencies {
    spigotAdventure("net.kyori:adventure-api:4.18.0")
    spigotAdventure("net.kyori:adventure-platform-bukkit:4.4.0")
    spigotAdventure("net.kyori:adventure-text-serializer-legacy:4.18.0")
}
val spigotPluginYml = tasks.register<Copy>("spigotPluginYml") {
    from("src/main/resources/plugin.yml")
    into(layout.buildDirectory.dir("spigot-yml"))
    filter { line ->
        if (line.startsWith("api-version")) "" else line.replace("\${version}", pluginVersion)
    }
}
val mainOutput = sourceSets.main.get().output
tasks.register<ShadowJar>("shadowJarSpigot") {
    dependsOn(spigotPluginYml, tasks.named("classes"))
    from(layout.buildDirectory.dir("spigot-yml")) { include("plugin.yml") }
    from(mainOutput) {
        exclude(
            "plugin.yml", "paper-plugin.yml",
            "dev/voidauth/bukkit/VoidAuthPaperWaitingWorld*.class",
            "dev/voidauth/bukkit/VoidAuthPaperDialogListeners*.class",
            "dev/voidauth/bukkit/VoidAuthPaperConfigureListener*.class",
            "dev/voidauth/bukkit/VoidAuthPaperClickListener*.class",
            "dev/voidauth/bukkit/VoidAuthPaperCloseListener*.class",
            "dev/voidauth/bukkit/VoidAuthPreJoinDialog*.class"
        )
    }
    configurations = listOf(spigotAdventure, project.configurations.runtimeClasspath.get())
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    mergeServiceFiles()
    append("META-INF/LICENSE")
    append("META-INF/NOTICE")
    exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
    archiveFileName = "VoidAuth-${project.version}-Spigot.jar"
    relocate("net.kyori.adventure", "dev.voidauth.libs.adventure")
    relocate("com.github.retrooper.packetevents", "dev.voidauth.libs.packetevents.api")
    relocate("io.github.retrooper.packetevents", "dev.voidauth.libs.packetevents.impl")
    relocate("org.bouncycastle", "dev.voidauth.libs.bouncycastle")
    relocate("com.zaxxer.hikari", "dev.voidauth.libs.hikari")
    relocate("com.fasterxml.jackson", "dev.voidauth.libs.jackson")
    relocate("com.google.zxing", "dev.voidauth.libs.zxing")
}
