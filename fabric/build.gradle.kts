plugins {
    id("net.fabricmc.fabric-loom") version "1.20.1"
}

dependencies {
    minecraft("com.mojang:minecraft:26.4")
    implementation("net.fabricmc:fabric-loader:0.20.1")
    implementation("net.fabricmc.fabric-api:fabric-api:0.169.3+26.4.1")
    implementation(project(":core"))
    include(project(":core"))
    // Loom's include configuration is non-transitive. Keep these aligned with :core's runtime graph.
    listOf(
        "org.bouncycastle:bcprov-jdk18on:1.87",
        "com.zaxxer:HikariCP:7.1.0",
        "com.fasterxml.jackson.core:jackson-databind:2.22.4",
        "com.fasterxml.jackson.core:jackson-annotations:2.22",
        "com.fasterxml.jackson.core:jackson-core:2.22.4",
        "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.22.4",
        "org.yaml:snakeyaml:2.5",
        "org.xerial:sqlite-jdbc:3.54.1.0",
        "com.h2database:h2:2.5.252",
        "org.jetbrains.kotlin:kotlin-stdlib:2.3.21",
        "com.mysql:mysql-connector-j:26.10.0",
        "com.google.protobuf:protobuf-java:4.36.1",
        "com.google.zxing:core:3.5.4"
    ).forEach { include(it) }
}

tasks.withType<JavaCompile>().configureEach { options.release = 25 }
val pluginVersion = project.version.toString()
tasks.processResources {
    inputs.property("pluginVersion", pluginVersion)
    filesMatching("fabric.mod.json") { expand("version" to pluginVersion) }
}
tasks.jar { archiveFileName = "VoidAuthFabric-${project.version}.jar" }
