import java.io.File

plugins {
    `java-library`
    id("com.gradleup.shadow") version "9.6.1"
    id("org.jetbrains.kotlin.jvm")
}

repositories {
    maven("https://repo.papermc.io/repository/maven-public/")
}

dependencies {
    implementation(project(":core"))
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.22.4")
    compileOnly("com.velocitypowered:velocity-api:4.3.2-SNAPSHOT")
    compileOnly("org.apache.logging.log4j:log4j-core:2.26.0")
    annotationProcessor("com.velocitypowered:velocity-api:4.3.2-SNAPSHOT")
    testImplementation("com.velocitypowered:velocity-api:4.3.2-SNAPSHOT")
    testImplementation("org.apache.logging.log4j:log4j-core:2.26.0")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.1.1")
}

tasks.test { useJUnitPlatform() }

tasks.withType<JavaCompile>().configureEach { options.release = 25 }
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
    }
}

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
