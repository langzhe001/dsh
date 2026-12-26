allprojects {
    repositories {
        // Official upstreams first; the Aliyun mirrors are opt-in only
        // (DSH_MAVEN_MIRRORS=1) and even then only a fallback after them.
        google()
        mavenCentral()
        if (System.getenv("DSH_MAVEN_MIRRORS") == "1") {
            maven { url = uri("https://maven.aliyun.com/repository/google") }
            maven { url = uri("https://maven.aliyun.com/repository/central") }
        }
        // libadb-android (self-ADB self-update path) is on JitPack only; keep
        // JitPack exclusive to its group so nothing else resolves from there.
        exclusiveContent {
            forRepository { maven { url = uri("https://jitpack.io") } }
            filter { includeGroup("com.github.MuntashirAkon") }
        }
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    project.evaluationDependsOn(":app")
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
