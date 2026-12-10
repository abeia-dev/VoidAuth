plugins {
    `java-library`
    id("com.gradleup.shadow") version "9.6.1"
    id("org.jetbrains.kotlin.jvm")
}

repositories {
    maven("https://repo.papermc.io/repository/maven-public/")
    maven("https://repo.codemc.io/repository/maven-releases/")
}

dependencies {
    implementation(project(":core"))
    implementation("com.github.retrooper:packetevents-spigot:2.14.0")
    compileOnly("io.papermc.paper:paper-api:26.3.build.265-stable")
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
