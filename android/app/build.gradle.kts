plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val repository: File = rootDir.parentFile

/** 与桌面端一致，取自 Cargo.toml。 */
val version = providers.fileContents(layout.projectDirectory.file("../../Cargo.toml")).asText.get()
    .let { Regex("""(?m)^version = "(\d+)\.(\d+)\.(\d+)"""").find(it)!!.destructured }
    .let { (major, minor, patch) -> Triple(major.toInt(), minor.toInt(), patch.toInt()) }

val rustLibs = layout.buildDirectory.dir("rustLibs")
val sharedAssets = layout.buildDirectory.dir("sharedAssets")

/** 用 cargo-ndk 构建 Rust 部分。是否需要重新编译由 cargo 判断，因此每次都运行。 */
val buildRust = tasks.register<Exec>("buildRust") {
    workingDir = repository
    environment("ANDROID_NDK_HOME", androidComponents.sdkComponents.ndkDirectory.get().asFile.path)
    commandLine(
        "cargo", "ndk", "-t", "arm64-v8a", "-P", "29", "-o", rustLibs.get().asFile.path,
        "build", "--release", "--locked", "-p", "ofl-android",
    )
}

/** 英文译文与桌面端共用。 */
val copySharedAssets = tasks.register<Copy>("copySharedAssets") {
    from(repository.resolve("gui/ui/i18n.js"))
    into(sharedAssets)
}

val keystore: String? = providers.environmentVariable("OFL_KEYSTORE").orNull

android {
    namespace = "link.openfar.android"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "link.openfar.android"
        minSdk = 29
        targetSdk = 36
        versionCode = version.first * 10000 + version.second * 100 + version.third
        versionName = version.toList().joinToString(".")
        ndk { abiFilters += "arm64-v8a" }
    }

    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("OFL_KEYSTORE_PASSWORD")
                keyAlias = "openfarlink"
                keyPassword = System.getenv("OFL_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // 没有密钥时得到未签名的安装包
            signingConfig = signingConfigs.findByName("release")
        }
        debug {
            // 调试版的签名与正式版不同，使用单独的包名，两者可以同时安装
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
        }
        // 内容与正式版相同，使用调试签名，供发布前试用
        create("preview") {
            initWith(getByName("release"))
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    buildFeatures { compose = true }

    sourceSets["main"].jniLibs.directories.add(rustLibs.get().asFile.path)
    sourceSets["main"].assets.directories.add(sharedAssets.get().asFile.path)

    testOptions.unitTests.isIncludeAndroidResources = true
}

tasks.named("preBuild") { dependsOn(copySharedAssets) }

// 单元测试不需要 Rust 部分
tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("JniLibFolders")) dependsOn(buildRust)
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.12.2")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation(platform("androidx.compose:compose-bom:2025.12.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.16")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
