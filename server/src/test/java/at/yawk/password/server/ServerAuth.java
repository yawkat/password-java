package at.yawk.password.server;

import at.yawk.password.AuthProtocol;
import at.yawk.password.HashUtil;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * A client's keys for the server tests: random Ed25519 and ML-DSA-65 key pairs and install salt, and request signing
 * as in {@code DatabaseClient}, for a protocol version.
 */
final class ServerAuth {
    final byte[] salt = HashUtil.generateRandomBytes(AuthProtocol.SALT_LENGTH);
    final KeyPair keyPair;
    final KeyPair mlDsaKeyPair;
    /**
     * The protocol version that {@link #header} signs for. {@link #registration()} is of this version too.
     */
    int version;

    ServerAuth() throws GeneralSecurityException {
        this(AuthProtocol.VERSION_HYBRID);
    }

    ServerAuth(int version) throws GeneralSecurityException {
        this.version = version;
        keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPairGenerator mlDsa = KeyPairGenerator.getInstance("ML-DSA");
        mlDsa.initialize(NamedParameterSpec.ML_DSA_65);
        mlDsaKeyPair = mlDsa.generateKeyPair();
    }

    byte[] registration() {
        return registration(version);
    }

    byte[] registration(int version) {
        byte[] body = new byte[AuthProtocol.registrationLength(version)];
        body[0] = (byte) version;
        System.arraycopy(salt, 0, body, 1, salt.length);
        // the raw keys are the end of the X.509 encoding
        byte[] encoded = keyPair.getPublic().getEncoded();
        System.arraycopy(encoded, encoded.length - AuthProtocol.ED25519_PUBLIC_KEY_LENGTH, body,
                         AuthProtocol.REGISTRATION_ED25519_OFFSET, AuthProtocol.ED25519_PUBLIC_KEY_LENGTH);
        if (version == AuthProtocol.VERSION_HYBRID) {
            byte[] mlDsa = mlDsaKeyPair.getPublic().getEncoded();
            System.arraycopy(mlDsa, mlDsa.length - AuthProtocol.ML_DSA_PUBLIC_KEY_LENGTH, body,
                             AuthProtocol.REGISTRATION_ML_DSA_OFFSET, AuthProtocol.ML_DSA_PUBLIC_KEY_LENGTH);
        }
        return body;
    }

    byte[] sign(byte[] input) throws GeneralSecurityException {
        Signature ed25519 = Signature.getInstance("Ed25519");
        ed25519.initSign(keyPair.getPrivate());
        ed25519.update(input);
        byte[] signature = ed25519.sign();
        if (version == AuthProtocol.VERSION_HYBRID) {
            Signature mlDsa = Signature.getInstance("ML-DSA");
            mlDsa.initSign(mlDsaKeyPair.getPrivate());
            mlDsa.update(input);
            byte[] second = mlDsa.sign();
            byte[] both = Arrays.copyOf(signature, signature.length + second.length);
            System.arraycopy(second, 0, both, signature.length, second.length);
            signature = both;
        }
        return signature;
    }

    String header(long timestamp, String method, String path, byte[] body) throws GeneralSecurityException {
        String nonce = HexFormat.of().formatHex(HashUtil.generateRandomBytes(AuthProtocol.NONCE_LENGTH));
        byte[] signature = sign(AuthProtocol.signingInput(version, timestamp, nonce, method, path, body));
        return timestamp + " " + nonce + " " + AuthProtocol.encodeSignature(version, signature);
    }

    String header(String method, String path, byte[] body) throws GeneralSecurityException {
        return header(System.currentTimeMillis(), method, path, body);
    }

    /**
     * A database of the given size with a valid header for this registration and random content.
     */
    byte[] database(int size) {
        byte[] db = HashUtil.generateRandomBytes(size);
        System.arraycopy(AuthProtocol.BLOB_MAGIC, 0, db, 0, AuthProtocol.BLOB_MAGIC.length);
        db[AuthProtocol.BLOB_MAGIC.length] = AuthProtocol.BLOB_VERSION;
        System.arraycopy(salt, 0, db, AuthProtocol.BLOB_INSTALL_SALT_OFFSET, salt.length);
        return db;
    }

    static byte[] withByte(byte[] data, int index, int value) {
        byte[] copy = Arrays.copyOf(data, data.length);
        copy[index] = (byte) value;
        return copy;
    }
}
