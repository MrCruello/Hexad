import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The signing key is never part of the project. Point HEXAD_SIGNING at a properties file with
// storeFile, storePassword, keyAlias and keyPassword. Without it the release APK is unsigned.
val signing = System.getenv("HEXAD_SIGNING")?.let { path -> Properties().apply { file(path).inputStream().use { load(it) } } }

android {
    namespace = "app.hexad.android"
    compileSdk = 36
    defaultConfig {
        applicationId = "app.hexad.android"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "1.1.0"
    }
    signingConfigs {
        if (signing != null) create("release") {
            storeFile = file(signing.getProperty("storeFile"))
            storePassword = signing.getProperty("storePassword")
            keyAlias = signing.getProperty("keyAlias")
            keyPassword = signing.getProperty("keyPassword")
        }
    }
    buildTypes {
        release {
            // Not shrunk: the code that ships is exactly the code that was tested.
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        isCoreLibraryDesugaringEnabled = true
    }
    buildFeatures { compose = true }
    dependenciesInfo { includeInApk = false }
    packaging { resources.excludes += setOf("META-INF/versions/**", "META-INF/*.md", "org/bouncycastle/pqc/**/*.properties") }
    lint { checkDependencies = true; fatal += "NewApi" }
    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.all {
            it.maxHeapSize = "3g"
            it.systemProperty("hexad.shots", System.getenv("HEXAD_SHOTS") ?: "")
            // Another address for Robolectric's Android files, if Maven Central limits downloads.
            System.getenv("ROBOLECTRIC_REPO")?.let { url -> it.systemProperty("robolectric.dependency.repo.url", url) }
            it.systemProperty("robolectric.graphicsMode", "NATIVE")
        }
    }
}

dependencies {
    implementation(project(":core"))
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    implementation(platform("androidx.compose:compose-bom:2025.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    testImplementation(platform("androidx.compose:compose-bom:2025.12.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
    testImplementation("org.robolectric:robolectric:4.16")
    testImplementation("junit:junit:4.13.2")
}
