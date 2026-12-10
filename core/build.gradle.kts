plugins {
    `java-library`
    id("org.jetbrains.kotlin.jvm")
}

tasks.withType<JavaCompile>().configureEach { options.release = 17 }

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

tasks.processResources {
    from(rootProject.layout.projectDirectory) {
        include("LICENSE", "THIRD_PARTY.md", "licenses/openlogin-MIT.txt", "licenses/apache-2.0.txt")
        into("META-INF/voidauth")
    }
}

dependencies {
    compileOnly("org.jspecify:jspecify:1.0.0")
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

tasks.test {
    useJUnitPlatform()
    // SQLite JDBC loads its native driver from the test classpath.
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
