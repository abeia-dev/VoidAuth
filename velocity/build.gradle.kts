/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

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
tasks.shadowJar {
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    filesMatching(listOf("META-INF/LICENSE*", "META-INF/NOTICE*", "META-INF/licenses/**")) {
        duplicatesStrategy = DuplicatesStrategy.INCLUDE
    }
    archiveFileName = "VoidAuthVelocity-${project.version}.jar"
    mergeServiceFiles()
    exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
    relocate("org.bouncycastle", "dev.voidauth.libs.bouncycastle")
    relocate("com.zaxxer.hikari", "dev.voidauth.libs.hikari")
    relocate("com.fasterxml.jackson", "dev.voidauth.libs.jackson")
}
