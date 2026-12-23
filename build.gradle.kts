plugins {
    java
    id("com.gradleup.shadow") version "9.6.1"
}

group = "com.omniburp"
version = "1.0.0"

repositories {
    mavenCentral()
}

// Builds with any JDK >= 21; bytecode targets Java 21 (the JRE bundled with current Burp releases).
tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:deprecation")
}

val jacksonVersion = "2.18.2"

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.5")
    implementation("com.fasterxml.jackson.core:jackson-databind:$jacksonVersion")
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:$jacksonVersion")

    testImplementation("net.portswigger.burp.extensions:montoya-api:2025.5")
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    // Local vulnerable lab (test-only): a real SQL database behind the SQL-injection endpoints.
    testImplementation("com.h2database:h2:2.3.232")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    systemProperty("junit.jupiter.execution.timeout.default", "240 s")
    systemProperty("junit.jupiter.execution.parallel.enabled", "true")   // only for classes marked @Execution(CONCURRENT)
    // test classes are independent (each starts its own servers on free ports)
    maxParallelForks = (Runtime.getRuntime().availableProcessors() / 3).coerceIn(1, 4)
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
    }
}

tasks.shadowJar {
    archiveBaseName.set("omniburp")
    archiveClassifier.set("all")
    archiveVersion.set("")
    relocate("com.fasterxml.jackson", "com.omniburp.shaded.jackson")
    relocate("org.yaml.snakeyaml", "com.omniburp.shaded.snakeyaml")
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    mergeServiceFiles()
    exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "module-info.class", "META-INF/versions/*/module-info.class")
    manifest {
        attributes("Implementation-Title" to "OmniBurp", "Implementation-Version" to project.version)
    }
}

tasks.build {
    dependsOn(tasks.shadowJar)
}

tasks.jar {
    archiveBaseName.set("omniburp")
}

// Starts the local vulnerable lab (Java + Python + Node targets) and an OmniBurp DevServer that has crawled it:
//   ./gradlew runLab            → dashboard URL with token is printed
tasks.register<JavaExec>("runLab") {
    group = "verification"
    description = "Runs the deliberately vulnerable local lab plus a pre-populated OmniBurp dashboard"
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.omniburp.lab.LabMain")
    workingDir = projectDir
    standardInput = System.`in`
}
