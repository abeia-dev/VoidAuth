plugins {
    id("org.jetbrains.kotlin.jvm") version "2.3.21" apply false
}

allprojects {
    tasks.withType<JavaCompile>().configureEach { options.encoding = "UTF-8" }
    group = "dev.voidauth"
    version = "0.1.3"
    repositories { mavenCentral() }
}

// Buildship/JDT sees Java sources but does not always put Kotlin output on the
// Eclipse classpath. Expose it so Java files can resolve Kotlin declarations in
// this mixed-language build (including the core project used by other modules).
subprojects {
    pluginManager.withPlugin("org.jetbrains.kotlin.jvm") {
        apply(plugin = "eclipse")
        extensions.configure<org.gradle.plugins.ide.eclipse.model.EclipseModel> {
            classpath.file.whenMerged(org.gradle.api.Action<org.gradle.plugins.ide.eclipse.model.Classpath> {
                val kotlinOutput = file("build/classes/kotlin/main")
                val reference = fileReference(kotlinOutput)
                if (entries.none { it is org.gradle.plugins.ide.eclipse.model.Library && it.path == reference.path }) {
                    entries.add(org.gradle.plugins.ide.eclipse.model.Library(reference))
                }
            })
        }
    }
}
