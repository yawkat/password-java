package at.yawk.password.client;

import at.yawk.password.AuthProtocol;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * The keys derived from the master password and the install salt: one Argon2id run gives the root key, from which
 * HKDF derives the authentication keys (Ed25519 and ML-DSA-65, see {@link AuthProtocol#VERSION_HYBRID}) and the
 * per-blob container keys.
 *
 * <p>The Argon2id parameters are fixed: they are the same for every protocol version. They are never read from the server or a
 * blob, so neither can make the client do more (or less) work.
 *
 * @author yawkat
 */
@Slf4j
final class KeyMaterial {
    /**
     * Argon2id with 64 MiB, 4 passes and 4 lanes. Stronger than the scrypt (N=2^16, r=8) of the old container, and
     * still faster than the old unlock, which ran scrypt twice.
     */
    static final int ARGON2_MEMORY_KIB = 64 * 1024;
    static final int ARGON2_ITERATIONS = 4;
    static final int ARGON2_PARALLELISM = 4;
    private static final int KEY_LENGTH = 32;
    static final int ROOT_KEY_LENGTH = KEY_LENGTH;

    private static final byte[] AUTH_INFO = "at.yawk.password/v1/auth".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ML_DSA_AUTH_INFO = "at.yawk.password/v2/auth-ml-dsa-65".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONTAINER_INFO = "at.yawk.password/v1/container".getBytes(StandardCharsets.UTF_8);

    private final byte[] installSalt;
    private final byte[] rootKey;
    private final Ed25519PrivateKeyParameters authKey;
    private final MLDSAPrivateKeyParameters mlDsaAuthKey;

    private KeyMaterial(byte[] installSalt, byte[] rootKey) {
        this.installSalt = installSalt.clone();
        this.rootKey = rootKey;
        byte[] seed = hkdf(rootKey, null, AUTH_INFO);
        this.authKey = new Ed25519PrivateKeyParameters(seed);
        Arrays.fill(seed, (byte) 0);
        // the seed of FIPS 204 ML-DSA.KeyGen_internal
        byte[] mlDsaSeed = hkdf(rootKey, null, ML_DSA_AUTH_INFO);
        this.mlDsaAuthKey = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, mlDsaSeed);
        Arrays.fill(mlDsaSeed, (byte) 0);
    }

    static KeyMaterial derive(byte[] password, byte[] installSalt) {
        if (installSalt.length != AuthProtocol.SALT_LENGTH) {
            throw new IllegalArgumentException("Invalid install salt length");
        }
        long start = System.nanoTime();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                               .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                               .withMemoryAsKB(ARGON2_MEMORY_KIB)
                               .withIterations(ARGON2_ITERATIONS)
                               .withParallelism(ARGON2_PARALLELISM)
                               .withSalt(installSalt)
                               .build());
        byte[] rootKey = new byte[KEY_LENGTH];
        generator.generateBytes(password, rootKey);
        log.debug("Key derivation took {} ms", (System.nanoTime() - start) / 1_000_000);
        return new KeyMaterial(installSalt, rootKey);
    }

    /**
     * Keys from a root key that {@link #getRootKey} exported earlier, without the password.
     */
    static KeyMaterial fromRootKey(byte[] installSalt, byte[] rootKey) {
        if (installSalt.length != AuthProtocol.SALT_LENGTH || rootKey.length != KEY_LENGTH) {
            throw new IllegalArgumentException("Invalid install salt or root key length");
        }
        return new KeyMaterial(installSalt, rootKey.clone());
    }

    /**
     * @return A copy of the root key, to be wiped by the caller. It opens the vault like the password, but only for
     * this install salt.
     */
    byte[] getRootKey() {
        return rootKey.clone();
    }

    byte[] getInstallSalt() {
        return installSalt.clone();
    }

    /**
     * The {@code PUT /register} body of a protocol version: version, install salt and public keys.
     */
    byte[] registration(int version) {
        byte[] body = new byte[AuthProtocol.registrationLength(version)];
        body[0] = (byte) version;
        System.arraycopy(installSalt, 0, body, 1, AuthProtocol.SALT_LENGTH);
        System.arraycopy(authKey.generatePublicKey().getEncoded(), 0, body, AuthProtocol.REGISTRATION_ED25519_OFFSET,
                         AuthProtocol.ED25519_PUBLIC_KEY_LENGTH);
        if (version == AuthProtocol.VERSION_HYBRID) {
            System.arraycopy(mlDsaAuthKey.getPublicKeyParameters().getEncoded(), 0, body,
                             AuthProtocol.REGISTRATION_ML_DSA_OFFSET, AuthProtocol.ML_DSA_PUBLIC_KEY_LENGTH);
        }
        return body;
    }

    /**
     * The request signature of a protocol version: Ed25519, followed by ML-DSA-65 for
     * {@link AuthProtocol#VERSION_HYBRID}.
     */
    byte[] sign(int version, byte[] message) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, authKey);
        signer.update(message, 0, message.length);
        byte[] ed25519 = signer.generateSignature();
        if (version == AuthProtocol.VERSION_ED25519) {
            return ed25519;
        }
        MLDSASigner mlDsaSigner = new MLDSASigner();
        mlDsaSigner.init(true, new ParametersWithRandom(mlDsaAuthKey, new SecureRandom()));
        mlDsaSigner.update(message, 0, message.length);
        byte[] mlDsa;
        try {
            mlDsa = mlDsaSigner.generateSignature();
        } catch (CryptoException e) {
            throw new IllegalStateException(e);
        }
        byte[] both = Arrays.copyOf(ed25519, ed25519.length + mlDsa.length);
        System.arraycopy(mlDsa, 0, both, ed25519.length, mlDsa.length);
        return both;
    }

    /**
     * The AES-256-GCM key of one blob, identified by its random blob salt.
     */
    byte[] containerKey(byte[] blobSalt) {
        return hkdf(rootKey, blobSalt, CONTAINER_INFO);
    }

    boolean hasInstallSalt(byte[] salt) {
        return Arrays.equals(installSalt, salt);
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[KEY_LENGTH];
        hkdf.generateBytes(out, 0, out.length);
        return out;
    }
}
