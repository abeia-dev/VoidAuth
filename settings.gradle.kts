pluginManagement {
    repositories {
        maven("https://maven.fabricmc.net/")
        gradlePluginPortal()
    }
}
rootProject.name = "voidauth"
include("core", "bukkit", "fabric", "velocity")
