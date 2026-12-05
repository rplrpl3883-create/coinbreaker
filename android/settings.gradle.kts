pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    // Same fix as x talk 0.83: the AGP marker is not on Maven Central and
    // the Plugin Portal 303-redirects it there (404), so a cold cache
    // cannot resolve the plugin id. Map it straight to the real module.
    resolutionStrategy {
        eachPlugin {
            if (requested.id.id == "com.android.application") {
                useModule("com.android.tools.build:gradle:8.10.1")
            }
        }
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "Coinbreaker"
include(":app")
