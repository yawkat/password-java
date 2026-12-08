package at.yawk.password;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import lombok.SneakyThrows;
import org.jetbrains.annotations.Nullable;
import lombok.experimental.UtilityClass;

/**
 * Wire constants of the authentication protocol, shared by client and server. See SPEC.md.
 *
 * <p>Requests to {@code /db} carry an {@value #AUTH_HEADER} header {@code <timestamp> <nonce> <signature>}: the
 * client's clock in unix milliseconds, {@value #NONCE_LENGTH} random bytes as hex, and the signature of
 * {@link #signingInput}: for {@link #VERSION_HYBRID} the base64 of the Ed25519 signature followed by the ML-DSA-65
 * signature, for {@link #VERSION_ED25519} the hex of the Ed25519 signature. There is no challenge: the timestamp bounds
 * how long a request stays valid, and the server remembers the nonces of accepted requests for that long.
 *
 * @author yawkat
 */
@UtilityClass
public class AuthProtocol {
    /**
     * Protocol version 1: requests are signed with Ed25519 alone. Only kept for servers registered before
     * {@link #VERSION_HYBRID}, which clients upgrade with {@code PUT /upgrade}.
     */
    public static final int VERSION_ED25519 = 1;
    /**
     * Protocol version 2: requests are signed with both Ed25519 and ML-DSA-65, and the server checks both. The key
     * derivation and blob format are those of version 1. A registration has one of the two versions, which is the only
     * parameter a server can choose; the key derivation parameters are hardcoded.
     */
    public static final int VERSION_HYBRID = 2;
    /**
     * The version of the blob format, in the blob header. Independent of the protocol version: both use this one.
     */
    public static final int BLOB_VERSION = 1;

    public static final String AUTH_HEADER = "X-Auth";

    /**
     * Path prefix of the 2FA vault: {@code /totp/salt}, {@code /totp/register} and {@code /totp/db} work like the
     * paths of the password vault, with their own registration. The signature covers the path, so a request for one
     * vault is never accepted by the other.
     */
    public static final String TOTP_VAULT_PREFIX = "/totp";

    public static final int SALT_LENGTH = 32;
    public static final int ED25519_PUBLIC_KEY_LENGTH = 32;
    public static final int ED25519_SIGNATURE_LENGTH = 64;
    public static final int ML_DSA_PUBLIC_KEY_LENGTH = 1952;
    public static final int ML_DSA_SIGNATURE_LENGTH = 3309;
    public static final int NONCE_LENGTH = 16;

    /**
     * {@code GET /salt} response: version byte, then the install salt.
     */
    public static final int SALT_RESPONSE_LENGTH = 1 + SALT_LENGTH;
    /**
     * Offset of the Ed25519 public key in a registration, after the version byte and the install salt. In a
     * {@link #VERSION_HYBRID} registration, the ML-DSA-65 public key follows.
     */
    public static final int REGISTRATION_ED25519_OFFSET = 1 + SALT_LENGTH;
    public static final int REGISTRATION_ML_DSA_OFFSET = REGISTRATION_ED25519_OFFSET + ED25519_PUBLIC_KEY_LENGTH;

    /**
     * Length of the {@code PUT /register} body of a protocol version: version byte, install salt, Ed25519 public key,
     * and for {@link #VERSION_HYBRID} the ML-DSA-65 public key.
     *
     * @return {@code -1} for an unknown version
     */
    public static int registrationLength(int version) {
        return switch (version) {
            case VERSION_ED25519 -> REGISTRATION_ML_DSA_OFFSET;
            case VERSION_HYBRID -> REGISTRATION_ML_DSA_OFFSET + ML_DSA_PUBLIC_KEY_LENGTH;
            default -> -1;
        };
    }

    /**
     * Length of the request signature of a protocol version: the Ed25519 signature, and for {@link #VERSION_HYBRID} the
     * ML-DSA-65 signature after it.
     *
     * @return {@code -1} for an unknown version
     */
    public static int signatureLength(int version) {
        return switch (version) {
            case VERSION_ED25519 -> ED25519_SIGNATURE_LENGTH;
            case VERSION_HYBRID -> ED25519_SIGNATURE_LENGTH + ML_DSA_SIGNATURE_LENGTH;
            default -> -1;
        };
    }

    /**
     * The signature in the {@value #AUTH_HEADER} header: hex for {@link #VERSION_ED25519}, base64 (with padding) for
     * {@link #VERSION_HYBRID}, which keeps the header short enough for the 8 KiB header limit of common proxies.
     */
    public static String encodeSignature(int version, byte[] signature) {
        return version == VERSION_ED25519 ?
                PlatformDependent.printHexBinary(signature) : Base64.getEncoder().encodeToString(signature);
    }

    /**
     * Reverse of {@link #encodeSignature}, checking the length.
     *
     * @return {@code null} if the signature is malformed
     */
    @Nullable
    public static byte[] decodeSignature(int version, String encoded) {
        byte[] signature;
        if (version == VERSION_ED25519) {
            signature = parseHex(encoded);
        } else {
            if (encoded.length() != (signatureLength(version) + 2) / 3 * 4) {
                return null;
            }
            try {
                signature = Base64.getDecoder().decode(encoded);
            } catch (IllegalArgumentException e) {
                return null;
            }
            // The decoder ignores the unused bits of the last character, so without this, one signature would have
            // several encodings
            if (!Base64.getEncoder().encodeToString(signature).equals(encoded)) {
                return null;
            }
        }
        return signature != null && signature.length == signatureLength(version) ? signature : null;
    }

    /**
     * How far the request timestamp may be from the server clock.
     */
    public static final long MAX_CLOCK_SKEW_MILLIS = 60_000;

    /**
     * Header of the encrypted blob: magic, version byte, install salt, blob salt, GCM nonce. The server checks the
     * magic, version and install salt on upload.
     */
    public static final byte[] BLOB_MAGIC = { 'P', 'W', 'D', 'B' };
    public static final int BLOB_SALT_LENGTH = 32;
    public static final int BLOB_NONCE_LENGTH = 12;
    public static final int BLOB_HEADER_LENGTH =
            BLOB_MAGIC.length + 1 + SALT_LENGTH + BLOB_SALT_LENGTH + BLOB_NONCE_LENGTH;
    public static final int BLOB_INSTALL_SALT_OFFSET = BLOB_MAGIC.length + 1;

    /**
     * The message that the {@value #AUTH_HEADER} signature covers (both signatures, for {@link #VERSION_HYBRID}). It is
     * text, so that it can be built with shell tools; none of the fields can contain a newline.
     */
    public static byte[] signingInput(int version, long timestampMillis, String nonceHex, String method, String path,
                                      byte[] body) {
        if (method.indexOf('\n') >= 0 || path.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Newline in method or path");
        }
        if (version != VERSION_ED25519 && version != VERSION_HYBRID) {
            throw new IllegalArgumentException("Unknown version");
        }
        // the version is signed, so a signature of one version can't pass for one of the other
        return ("at.yawk.password/v" + version + "/request\n" +
                timestampMillis + "\n" +
                nonceHex + "\n" +
                method + "\n" +
                path + "\n" +
                PlatformDependent.printHexBinary(sha256(body)) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    @SneakyThrows(NoSuchAlgorithmException.class)
    private static byte[] sha256(byte[] data) {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    /**
     * Parse lowercase or uppercase hex, returning {@code null} if it is malformed. (Android lacks
     * {@code java.util.HexFormat}.)
     */
    @Nullable
    public static byte[] parseHex(String hex) {
        if (hex.length() % 2 != 0) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = hexDigit(hex.charAt(2 * i));
            int lo = hexDigit(hex.charAt(2 * i + 1));
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) (hi << 4 | lo);
        }
        return out;
    }

    /**
     * @return The value of an ASCII hex digit, or -1 if it is none
     */
    public static int hexDigit(char c) {
        // Character.digit would also accept non-ASCII digits
        return c < 128 ? Character.digit(c, 16) : -1;
    }
}
