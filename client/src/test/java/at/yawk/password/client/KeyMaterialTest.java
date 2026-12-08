package at.yawk.password.client;

import at.yawk.password.AuthProtocol;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pins the key derivation. The expected values come from independent implementations: the {@code argon2} CLI of
 * libargon2 ({@code printf password | argon2 <salt> -id -m 16 -t 4 -p 4 -l 32 -r}) and {@code openssl kdf HKDF} /
 * {@code openssl pkeyutl} for the rest. Changing them locks every user out, so this needs a new protocol version.
 */
public class KeyMaterialTest {
    /**
     * 32 ASCII zeros, as passed to the argon2 CLI.
     */
    static final byte[] SALT = "00000000000000000000000000000000".getBytes(StandardCharsets.US_ASCII);
    static final byte[] PASSWORD = "password".getBytes(StandardCharsets.UTF_8);

    private static final KeyMaterial KEYS = KeyMaterial.derive(PASSWORD, SALT);

    @Test
    public void publicKey() {
        // argon2id -> 992966328d1e9754d7349d795a9952ad811fbe51da7d344c4131abe7a479b89c
        //   -> HKDF (info at.yawk.password/v1/auth) -> Ed25519 seed d3324e23aa3379e801a1b2f2bdba2112210dfc4343bcad23b07fe0e6fafe91ab
        byte[] registration = KEYS.registration(AuthProtocol.VERSION_ED25519);
        Assert.assertEquals(registration.length, 65);
        Assert.assertEquals(registration[0], 1);
        Assert.assertEquals(Arrays.copyOfRange(registration, 1, 33), SALT);
        Assert.assertEquals(HexFormat.of().formatHex(registration, 33, 65),
                            "7c9d3f177b79c1cb0310b940a0a790df08eb95c70c24451066e374c987f315ae");
    }

    @Test
    public void hybridPublicKey() throws Exception {
        // HKDF (info at.yawk.password/v2/auth-ml-dsa-65) -> ML-DSA-65 seed
        //   982035d5545350e751b22d811e34a099ed372f54782a8ce01d641b0975e2f483, whose public key OpenSSL derives from
        //   the PKCS#8 3034020100300b06096086480165030403120422 8020 <seed>
        byte[] registration = KEYS.registration(AuthProtocol.VERSION_HYBRID);
        Assert.assertEquals(registration.length, 1 + 32 + 32 + 1952);
        Assert.assertEquals(registration[0], 2);
        Assert.assertEquals(Arrays.copyOfRange(registration, 1, 65),
                            Arrays.copyOfRange(KEYS.registration(AuthProtocol.VERSION_ED25519), 1, 65),
                            "same salt and Ed25519 key");
        Assert.assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                                    Arrays.copyOfRange(registration, 65, registration.length))),
                            "b7c3a06d32ba2488696aa20c7db54c26451b965d232bdb7d575eece930edd5ea");
    }

    @Test
    public void hybridSignature() throws Exception {
        byte[] message = "hello".getBytes(StandardCharsets.US_ASCII);
        byte[] signature = KEYS.sign(AuthProtocol.VERSION_HYBRID, message);
        Assert.assertEquals(signature.length, 64 + 3309);
        // Ed25519 first, as in version 1
        Assert.assertEquals(Arrays.copyOf(signature, 64), KEYS.sign(AuthProtocol.VERSION_ED25519, message));
        byte[] registration = KEYS.registration(AuthProtocol.VERSION_HYBRID);
        byte[] spki = HexFormat.of().parseHex("308207b2300b0609608648016503040312038207a100");
        spki = Arrays.copyOf(spki, spki.length + 1952);
        System.arraycopy(registration, 65, spki, 22, 1952);
        Signature verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki)));
        verifier.update(message);
        Assert.assertTrue(verifier.verify(Arrays.copyOfRange(signature, 64, signature.length)));
    }

    @Test
    public void signature() {
        // Ed25519 is deterministic
        Assert.assertEquals(HexFormat.of().formatHex(KEYS.sign(AuthProtocol.VERSION_ED25519,
                                                                 "hello".getBytes(StandardCharsets.US_ASCII))),
                            "b041a31fdff0db3ae6ccafe3af276d31e15aad404f46cec09d11e0a0e73144bd" +
                            "8a86cb093c3f56407d3553e21e4c17a13cb45ba116f11bfbeece0bdc2830a304");
    }

    @Test
    public void containerKey() {
        byte[] blobSalt = new byte[32];
        Arrays.fill(blobSalt, (byte) 0x11);
        Assert.assertEquals(HexFormat.of().formatHex(KEYS.containerKey(blobSalt)),
                            "b04094e988db1e61354d27da74734dd1e3474dc6245e72550636895250fbd44d");
    }

    @Test
    public void rejectsBadSalt() {
        Assert.assertThrows(IllegalArgumentException.class, () -> KeyMaterial.derive(PASSWORD, new byte[16]));
    }
}
