/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

allprojects {
    tasks.withType<JavaCompile>().configureEach { options.encoding = "UTF-8" }
    group = "dev.voidauth"
    version = "0.1.1"
    repositories { mavenCentral() }
}
