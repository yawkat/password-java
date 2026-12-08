plugins {
    alias(libs.plugins.micronaut.application)
    `java-test-fixtures`
}

micronaut {
    version = libs.versions.micronaut.platform.get()
    runtime("netty")
    testRuntime("none")
    processing {
        incremental(true)
        annotations("at.yawk.password.server.*")
    }
}

// Deployed as the application plugin's distribution (installDist: lib/*.jar plus start scripts) rather than a fat
// jar, since Micronaut doesn't support shading well.
application {
    mainClass = "at.yawk.password.server.DatabaseServer"
}

// the Argon2id script of hash-wasm, copied out of its webjar into the resources of the web client (web/)
val hashWasm by configurations.creating {
    isCanBeConsumed = false
    isTransitive = false
}

// ML-DSA of noble-post-quantum and the files it imports from noble-hashes and noble-curves, for the web client
val noble by configurations.creating {
    isCanBeConsumed = false
    isTransitive = false
}

dependencies {
    hashWasm(libs.hash.wasm)
    for (library in listOf(libs.noble.post.quantum, libs.noble.hashes, libs.noble.curves)) {
        noble(library) {
            artifact {
                type = "tgz"
                extension = "tgz"
            }
        }
    }
    api(project(":shared"))
    implementation(libs.jopt.simple)
    // JSON for Micronaut's default error responses
    runtimeOnly(libs.micronaut.serde.jackson)
    runtimeOnly(libs.logback.classic)

    // TestServer, which the server and client tests use to run the real server on a random port
    testFixturesApi(libs.micronaut.http.server)
    testImplementation(libs.micronaut.http.client)
}

tasks.processResources {
    from({ hashWasm.map { zipTree(it) } }) {
        include("META-INF/resources/webjars/hash-wasm/*/dist/argon2.umd.min.js")
        include("META-INF/resources/webjars/hash-wasm/*/LICENSE")
        eachFile {
            // everything in web/ is served, so keep the license out of it
            path = if (name == "LICENSE") "META-INF/licenses/hash-wasm/LICENSE" else "web/argon2.js"
        }
        includeEmptyDirs = false
    }
    // Served as web/noble/<package>/<file>. The browser can't resolve their imports of other packages
    // ("@noble/hashes/sha3.js"), so those are made relative, which needs no import map (and no inline script, which the
    // CSP forbids).
    val nobleFiles = mapOf(
        "post-quantum" to listOf("ml-dsa.js", "_crystals.js", "utils.js"),
        "hashes" to listOf("sha3.js", "_u64.js", "utils.js"),
        "curves" to listOf("utils.js", "abstract/fft.js", "abstract/modular.js"),
    )
    for ((name, files) in nobleFiles) {
        from({ noble.filter { it.name.startsWith("$name-") }.map { tarTree(it) } }) {
            include(files.map { "package/$it" } + "package/LICENSE")
            eachFile {
                val file = path.removePrefix("package/")
                path = if (file == "LICENSE") "META-INF/licenses/noble-$name/LICENSE" else "web/noble/$name/$file"
                if (file.endsWith(".js")) {
                    // from web/noble/<name>/<file> to web/noble/
                    val up = "../".repeat(file.count { it == '/' } + 1)
                    filter { line -> line.replace(Regex("(from\\s*['\"])@noble/"), "$1$up") }
                }
            }
            includeEmptyDirs = false
        }
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 25
}
