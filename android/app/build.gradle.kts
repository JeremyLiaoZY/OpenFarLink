plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val rustLibs = layout.buildDirectory.dir("rustLibs")

/** 用 cargo-ndk 构建 Rust 部分。是否需要重新编译由 cargo 判断，因此每次都运行。 */
val buildRust = tasks.register<Exec>("buildRust") {
    workingDir = rootDir.parentFile
    environment("ANDROID_NDK_HOME", androidComponents.sdkComponents.ndkDirectory.get().asFile.path)
    commandLine(
        "cargo", "ndk", "-t", "arm64-v8a", "-P", "29", "-o", rustLibs.get().asFile.path,
        "build", "--release", "--locked", "-p", "ofl-android",
    )
}

android {
    namespace = "link.openfar.android"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "link.openfar.android"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.2.0"
        ndk { abiFilters += "arm64-v8a" }
    }

    buildTypes {
        debug {
            // 调试版的签名与正式版不同，使用单独的包名，两者可以同时安装
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
        }
    }

    buildFeatures { compose = true }

    sourceSets["main"].jniLibs.directories.add(rustLibs.get().asFile.path)
}

tasks.named("preBuild") { dependsOn(buildRust) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.12.2")
}
