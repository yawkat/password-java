// In the client's package, for its package-private KeyMaterial, BlobCodec and LegacyBlob
package at.yawk.password.client

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import at.yawk.password.AuthProtocol
import at.yawk.password.MultiFileLocalStorageProvider
import at.yawk.password.model.DecryptedBlob
import at.yawk.password.model.PasswordBlob
import at.yawk.password.model.PasswordEntry
import at.yawk.password.passkey.PasskeyAuthenticator
import at.yawk.password.passkey.WebAuthnJson
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.File
import java.io.IOException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs the libraries the app relies on (Jackson, BouncyCastle, JCA AES-GCM, java.nio.file, the passkeys' P-256) on the device, which catches calls of
 * JDK methods that its Android version lacks: those only fail at runtime there. CI runs this on the oldest supported
 * version (API 29).
 */
@RunWith(AndroidJUnit4::class)
class DeviceCompatibilityTest {
    private val password = "fixture-password".toByteArray()
    private val dir: File = File(
        InstrumentationRegistry.getInstrumentation().targetContext.cacheDir,
        "compat-test-${System.nanoTime()}",
    ).apply { mkdirs() }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun blob(vararg entries: Pair<String, String>) = PasswordBlob().apply {
        for ((name, value) in entries) {
            val entry = PasswordEntry()
            entry.name = name
            entry.value = value
            passwords.add(entry)
        }
    }

    @Test
    fun keyDerivation() {
        // Argon2id, HKDF and Ed25519, same vector as KeyMaterialTest in :client
        val start = System.nanoTime()
        val keys = KeyMaterial.derive("password".toByteArray(), "0".repeat(32).toByteArray())
        Log.i("DeviceCompatibilityTest", "Key derivation took ${(System.nanoTime() - start) / 1_000_000} ms")
        assertEquals(
            "7c9d3f177b79c1cb0310b940a0a790df08eb95c70c24451066e374c987f315ae",
            keys.registration(AuthProtocol.VERSION_ED25519).copyOfRange(33, 65).joinToString("") { "%02x".format(it) },
        )
        assertEquals(
            "b041a31fdff0db3ae6ccafe3af276d31e15aad404f46cec09d11e0a0e73144bd" +
                "8a86cb093c3f56407d3553e21e4c17a13cb45ba116f11bfbeece0bdc2830a304",
            keys.sign(AuthProtocol.VERSION_ED25519, "hello".toByteArray()).joinToString("") { "%02x".format(it) },
        )
        // BouncyCastle's ML-DSA-65 from the seed: the public key that KeyMaterialTest pins against OpenSSL, and a
        // hybrid signature of the expected length (ML-DSA signatures are randomized)
        val registration = keys.registration(AuthProtocol.VERSION_HYBRID)
        assertEquals(
            "b7c3a06d32ba2488696aa20c7db54c26451b965d232bdb7d575eece930edd5ea",
            MessageDigest.getInstance("SHA-256").digest(registration.copyOfRange(65, registration.size))
                .joinToString("") { "%02x".format(it) },
        )
        assertEquals(64 + 3309, keys.sign(AuthProtocol.VERSION_HYBRID, "hello".toByteArray()).size)
    }

    @Test
    fun blobCodecRoundTrip() {
        val keys = KeyMaterial.derive(password, ByteArray(32))
        val decrypted = DecryptedBlob<PasswordBlob>().apply {
            data = blob("example.com" to "hunter2\nuser")
            revision = 3
        }
        val encrypted = BlobCodec.encrypt(ObjectMapper(), keys, decrypted)
        assertEquals(decrypted, BlobCodec.decrypt(ObjectMapper(), keys, encrypted, PasswordBlob::class.java,
                                                         PasswordBlob.VERSIONS))
    }

    @Test
    fun readsLegacyFixture() {
        // written by the old desktop client with Jackson 3, see LegacyBlobTest in :client
        val bytes = javaClass.getResourceAsStream("jackson3-db.bin")!!.use { it.readBytes() }
        val entries = LegacyBlob.decrypt(ObjectMapper(), password, bytes).data.passwords
        assertEquals(listOf("example.com", "Bänk 🔑", "empty"), entries.map { it.name })
        assertEquals("pässwörd€\t\u0001", entries[1].value)
    }

    @Test
    fun localStorage() {
        val storage = MultiFileLocalStorageProvider(dir)
        storage.save(byteArrayOf(1, 2, 3))
        assertArrayEquals(byteArrayOf(1, 2, 3), storage.load())
        assertTrue(File(dir, "latest").exists())
    }

    @Test
    fun clientLoadsAndSavesLocalCopy() {
        // a local copy, as the client leaves it after an unlock
        val keys = KeyMaterial.derive(password, ByteArray(32))
        val decrypted = DecryptedBlob<PasswordBlob>().apply { data = blob("a" to "1") }
        MultiFileLocalStorageProvider(dir).save(BlobCodec.encrypt(ObjectMapper(), keys, decrypted))

        // nothing listens on port 1: the client loads the local copy, saves locally, then fails the upload
        val client = PasswordClient("http://127.0.0.1:1", MultiFileLocalStorageProvider(dir), password)
        val loaded = client.load()
        assertEquals(ClientValue.LocalReason.SERVER_UNAVAILABLE, loaded.localReason)
        assertEquals(listOf("a"), loaded.value!!.passwords.map { it.name })
        try {
            client.save(blob("b" to "2"))
            fail("upload should fail")
        } catch (expected: IOException) {
        }
        val reloaded = PasswordClient("http://127.0.0.1:1", MultiFileLocalStorageProvider(dir), password).load()
        assertEquals(listOf("b"), reloaded.value!!.passwords.map { it.name })
    }

    @Test
    fun passkey() {
        // BouncyCastle's P-256, java.util.Base64 and the JSON of the credential provider; checked by Android's JCA
        val passkey = PasskeyAuthenticator.create("example.com", byteArrayOf(1, 2), "alice", "Alice", 0)
        val clientData = WebAuthnJson.clientDataJson("webauthn.get", byteArrayOf(3), "https://example.com", null)
        val authData = PasskeyAuthenticator.assertionAuthData("example.com", true)
        val signature = PasskeyAuthenticator.sign(passkey, authData, PasskeyAuthenticator.sha256(clientData))
        val json = ObjectMapper().readTree(WebAuthnJson.assertionResponse(passkey, clientData, authData, signature))
        assertEquals(passkey.credentialId, json.path("id").asText())

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(PasskeyAuthenticator.spkiPublicKey(passkey))),
        )
        verifier.update(authData)
        verifier.update(PasskeyAuthenticator.sha256(clientData))
        assertTrue(verifier.verify(signature))
    }

    @Test
    fun passkeyAlgorithms() {
        // BouncyCastle's RSA, P-384, ML-DSA and PKCS#8 on the device. Android's JCA verifies the classical ones; it has
        // no ML-DSA, so that only checks that a key can be made, stored and used.
        val clientDataHash = PasskeyAuthenticator.sha256(byteArrayOf(4))
        val authData = PasskeyAuthenticator.assertionAuthData("example.com", true)
        for (algorithm in PasskeyAuthenticator.Algorithm.values()) {
            val passkey = PasskeyAuthenticator.create("example.com", byteArrayOf(1), "alice", "", 0, algorithm)
            assertEquals(algorithm, PasskeyAuthenticator.algorithm(passkey))
            val signature = PasskeyAuthenticator.sign(passkey, authData, clientDataHash)
            PasskeyAuthenticator.cosePublicKey(passkey)
            val jca = when (algorithm) {
                PasskeyAuthenticator.Algorithm.ES256 -> "EC" to "SHA256withECDSA"
                PasskeyAuthenticator.Algorithm.ES384 -> "EC" to "SHA384withECDSA"
                PasskeyAuthenticator.Algorithm.RS256 -> "RSA" to "SHA256withRSA"
                else -> null
            } ?: continue
            val verifier = Signature.getInstance(jca.second)
            verifier.initVerify(
                KeyFactory.getInstance(jca.first)
                    .generatePublic(X509EncodedKeySpec(PasskeyAuthenticator.spkiPublicKey(passkey))),
            )
            verifier.update(authData)
            verifier.update(clientDataHash)
            assertTrue("$algorithm", verifier.verify(signature))
        }
    }
}
