plugins {
    id("org.jetbrains.kotlin.jvm") version "2.3.21" apply false
}

allprojects {
    tasks.withType<JavaCompile>().configureEach { options.encoding = "UTF-8" }
    group = "dev.voidauth"
    version = "0.1.11"
    repositories { mavenCentral() }
}

// Buildship imports the Eclipse dependency model; JDT does not compile Kotlin
// sources from a referenced Java project. Add the compiled Kotlin folders to
// the IDE model without adding them to the Gradle compile/runtime classpaths.
subprojects {
    pluginManager.withPlugin("java") {
        apply(plugin = "eclipse")
        val eclipseKotlin = configurations.create("eclipseKotlin") {
            isCanBeConsumed = false
        }
        pluginManager.withPlugin("org.jetbrains.kotlin.jvm") {
            dependencies.add(eclipseKotlin.name, files(layout.buildDirectory.dir("classes/kotlin/main")))
        }
        if (path != ":core") {
            val coreOutput = rootProject.project(":core").layout.buildDirectory.dir("classes/kotlin/main")
            dependencies.add(eclipseKotlin.name, files(coreOutput))
        }
        extensions.configure<org.gradle.plugins.ide.eclipse.model.EclipseModel> {
            classpath.plusConfigurations.add(eclipseKotlin)
        }
    }
}
