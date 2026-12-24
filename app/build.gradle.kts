plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.hicarprobe"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.example.hicarprobe"
        minSdk = 26
        targetSdk = 34
        versionCode = 2
        versionName = "2026.12.24-101全字段版"
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
}
