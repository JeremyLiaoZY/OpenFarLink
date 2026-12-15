buildscript {
    dependencies {
        // 安卓插件自带 Kotlin 支持，这里指定版本，与 Compose 编译插件一致
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.5.0")
    }
}

plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
}
