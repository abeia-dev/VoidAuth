allprojects {
    tasks.withType<JavaCompile>().configureEach { options.encoding = "UTF-8" }
    group = "dev.voidauth"
    version = "0.1.0"
    repositories { mavenCentral() }
}
