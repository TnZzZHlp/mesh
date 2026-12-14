plugins {
    id("com.android.application") version "8.9.2"
    kotlin("android") version "2.1.21"
    kotlin("plugin.compose") version "2.1.21"
    kotlin("plugin.serialization") version "2.1.21"
}

android {
    namespace = "io.mesh.android"
    compileSdk = 35
    ndkVersion = "29.0.14206865"
    defaultConfig {
        applicationId = "io.mesh.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1"
        ndk.abiFilters += if (providers.gradleProperty("arm64Only").orNull == "true") {
            listOf("arm64-v8a")
        } else {
            listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }
    buildFeatures { compose = true }
    sourceSets["main"].java.srcDir("src/main/generated")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildTypes.getByName("release") {
        isMinifyEnabled = true
        isShrinkResources = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
    val credentials = listOf("MESH_KEYSTORE_PATH", "MESH_KEYSTORE_PASSWORD", "MESH_KEY_ALIAS", "MESH_KEY_PASSWORD")
        .map { System.getenv(it) }
    if (credentials.all { !it.isNullOrBlank() }) {
        val signing = signingConfigs.create("meshRelease") {
            storeFile = file(credentials[0]!!)
            storePassword = credentials[1]
            keyAlias = credentials[2]
            keyPassword = credentials[3]
        }
        buildTypes["release"].signingConfig = signing
    }
}

kotlin { compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.0")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")
    testImplementation("junit:junit:4.13.2")
}
