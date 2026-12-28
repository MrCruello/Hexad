pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "hexad-android"
include("app", "core")
// The same OpenPGP code as the desktop version.
project(":core").projectDir = file("../core")
