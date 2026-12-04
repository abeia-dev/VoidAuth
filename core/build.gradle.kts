/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

plugins { `java-library` }

tasks.withType<JavaCompile>().configureEach { options.release = 17 }

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.zaxxer:HikariCP:7.1.0")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.22.4")
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.22.4")
    implementation("com.google.zxing:core:3.5.4")
    runtimeOnly("org.xerial:sqlite-jdbc:3.54.1.0")
    runtimeOnly("com.h2database:h2:2.5.252")
    runtimeOnly("com.mysql:mysql-connector-j:26.10.0")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.1")
    testImplementation("com.google.zxing:javase:3.5.4")
    testRuntimeOnly("org.xerial:sqlite-jdbc:3.54.1.0")
    testRuntimeOnly("com.h2database:h2:2.5.252")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.1.1")
}

tasks.test { useJUnitPlatform() }
