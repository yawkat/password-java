package at.yawk.password.passkey;

import at.yawk.password.HashUtil;
import at.yawk.password.model.Passkey;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;
import org.jetbrains.annotations.Nullable;

/**
 * The authenticator side of WebAuthn for the passkeys of the vault, shared by the Android credential provider and the
 * desktop security key: creating a passkey, and the authenticator data, attestation and signatures that a relying
 * party checks.
 *
 * <p>A new passkey gets the strongest {@link Algorithm} that the relying party accepts, whatever order the relying
 * party lists them in: 256-bit elliptic curves (ES256) may be broken sooner than expected, so ES256 is only used if
 * the relying party accepts nothing else. Passkeys are synced, so the signature counter is always 0 (which tells
 * relying parties not to check it) and the backup flags are set. Attestation is {@code none}, with an all-zero AAGUID.
 *
 * @author yawkat
 */
public final class PasskeyAuthenticator {
    /**
     * COSE algorithm identifier of ES256.
     */
    public static final long COSE_ES256 = -7;
    /**
     * We make no claim about the make of the authenticator.
     */
    public static final byte[] AAGUID = new byte[16];

    static final int FLAG_UP = 0x01;
    static final int FLAG_UV = 0x04;
    static final int FLAG_BE = 0x08;
    static final int FLAG_BS = 0x10;
    static final int FLAG_AT = 0x40;

    static final int CREDENTIAL_ID_LENGTH = 32;
    /**
     * Length of an ES256 private key, the raw scalar. Keys of the other algorithms are PKCS#8, which is always longer.
     */
    private static final int ES256_PRIVATE_KEY_LENGTH = 32;
    // 2048 rather than 3072: webauthn-rs (e.g. Vaultwarden) only accepts 2048-bit RS256 keys, the size of Windows
    // Hello's, which is what relying parties list RS256 for
    static final int RSA_KEY_BITS = 2048;
    private static final BigInteger RSA_PUBLIC_EXPONENT = BigInteger.valueOf(65537);
    private static final int ML_DSA_SEED_LENGTH = 32;

    private static final ECNamedDomainParameters P256 = namedCurve(SECObjectIdentifiers.secp256r1);
    private static final ECNamedDomainParameters P384 = namedCurve(SECObjectIdentifiers.secp384r1);

    private static ECNamedDomainParameters namedCurve(ASN1ObjectIdentifier oid) {
        X9ECParameters curve = CustomNamedCurves.getByOID(oid);
        return new ECNamedDomainParameters(oid, curve);
    }

    /**
     * The signature algorithms we can create passkeys for, strongest first.
     */
    public enum Algorithm {
        /**
         * ML-DSA-65 (FIPS 204, RFC 9964). The private key is the 32-byte seed, in PKCS#8.
         */
        ML_DSA_65(-49),
        ML_DSA_87(-50),
        ML_DSA_44(-48),
        /**
         * ECDSA P-384 with SHA-384. The private key is PKCS#8.
         */
        ES384(-35),
        /**
         * RSASSA-PKCS1-v1_5 with SHA-256, with a {@value #RSA_KEY_BITS}-bit key. The private key is PKCS#8.
         */
        RS256(-257),
        /**
         * ECDSA P-256 with SHA-256. The private key is the raw 32-byte scalar, as passkeys were stored before there were
         * other algorithms.
         */
        ES256(COSE_ES256);

        /**
         * The COSE algorithm identifier.
         */
        public final long cose;

        Algorithm(long cose) {
            this.cose = cose;
        }

        /**
         * The COSE identifiers of all algorithms, strongest first, e.g. for {@code authenticatorGetInfo}.
         */
        public static List<Long> coseIdentifiers() {
            List<Long> ids = new ArrayList<>();
            for (Algorithm algorithm : values()) {
                ids.add(algorithm.cose);
            }
            return ids;
        }

        /**
         * The strongest algorithm among the COSE identifiers that the relying party accepts.
         *
         * @return {@code null} if it accepts none that we support
         */
        @Nullable
        public static Algorithm choose(Collection<Long> accepted) {
            for (Algorithm algorithm : values()) {
                if (accepted.contains(algorithm.cose)) {
                    return algorithm;
                }
            }
            return null;
        }

        @Nullable
        private MLDSAParameters mlDsaParameters() {
            return switch (this) {
                case ML_DSA_44 -> MLDSAParameters.ml_dsa_44;
                case ML_DSA_65 -> MLDSAParameters.ml_dsa_65;
                case ML_DSA_87 -> MLDSAParameters.ml_dsa_87;
                default -> null;
            };
        }
    }

    private PasskeyAuthenticator() {
    }

    /**
     * Create a new ES256 passkey. Only for tests and for relying parties that accept nothing else, see
     * {@link Algorithm#choose}.
     */
    public static Passkey create(String rpId, byte[] userHandle, String userName, String userDisplayName, long now) {
        return create(rpId, userHandle, userName, userDisplayName, now, Algorithm.ES256);
    }

    /**
     * Create a new passkey with a random key pair and credential ID.
     *
     * @param userHandle {@code user.id} of the relying party, 1 to 64 bytes
     * @param now        Creation time, milliseconds since the epoch
     */
    public static Passkey create(String rpId, byte[] userHandle, String userName, String userDisplayName, long now,
                                 Algorithm algorithm) {
        if (rpId.isEmpty()) {
            throw new IllegalArgumentException("Empty relying party ID");
        }
        if (userHandle.length == 0 || userHandle.length > 64) {
            throw new IllegalArgumentException("Invalid user handle length");
        }
        Passkey passkey = new Passkey();
        passkey.setRpId(rpId);
        passkey.setCredentialId(base64Url(HashUtil.generateRandomBytes(CREDENTIAL_ID_LENGTH)));
        passkey.setUserHandle(base64Url(userHandle));
        passkey.setUserName(userName);
        passkey.setUserDisplayName(userDisplayName);
        passkey.setPrivateKey(base64Url(generatePrivateKey(algorithm)));
        passkey.setCreated(now);
        return passkey;
    }

    private static byte[] generatePrivateKey(Algorithm algorithm) {
        AsymmetricKeyParameter key = switch (algorithm) {
            // the raw scalar, see below
            case ES256 -> null;
            case ES384 -> new ECPrivateKeyParameters(randomScalar(P384), P384);
            case RS256 -> {
                RSAKeyPairGenerator generator = new RSAKeyPairGenerator();
                generator.init(new RSAKeyGenerationParameters(RSA_PUBLIC_EXPONENT, new SecureRandom(), RSA_KEY_BITS,
                                                              100));
                AsymmetricCipherKeyPair pair = generator.generateKeyPair();
                yield pair.getPrivate();
            }
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
                byte[] seed = HashUtil.generateRandomBytes(ML_DSA_SEED_LENGTH);
                yield new MLDSAPrivateKeyParameters(algorithm.mlDsaParameters(), seed)
                        .getParametersWithFormat(MLDSAPrivateKeyParameters.SEED_ONLY);
            }
        };
        if (key == null) {
            return BigIntegers.asUnsignedByteArray(ES256_PRIVATE_KEY_LENGTH, randomScalar(P256));
        }
        try {
            return PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static BigInteger randomScalar(ECNamedDomainParameters curve) {
        int length = BigIntegers.getUnsignedByteLength(curve.getN());
        BigInteger d;
        do {
            d = BigIntegers.fromUnsignedByteArray(HashUtil.generateRandomBytes(length));
        } while (d.signum() == 0 || d.compareTo(curve.getN()) >= 0);
        return d;
    }

    /**
     * The passkeys of {@code passkeys} for the relying party, in the order given. Passkeys that can't be used (an
     * invalid credential ID, user handle or private key, e.g. written by a broken client) are left out.
     *
     * @param allowList Credential IDs that the relying party accepts, or {@code null} or empty for any (a discoverable
     *                  credential request)
     */
    public static List<Passkey> find(Collection<Passkey> passkeys, String rpId, @Nullable Collection<byte[]> allowList) {
        List<Passkey> found = new ArrayList<>();
        for (Passkey passkey : passkeys) {
            if (!passkey.getRpId().equals(rpId)) {
                continue;
            }
            byte[] id;
            try {
                id = credentialId(passkey);
                userHandle(passkey);
                privateKey(passkey);
            } catch (IllegalArgumentException e) {
                continue;
            }
            if (allowList != null && !allowList.isEmpty() &&
                allowList.stream().noneMatch(allowed -> Arrays.equals(allowed, id))) {
                continue;
            }
            found.add(passkey);
        }
        return found;
    }

    /**
     * Authenticator data for creating {@code passkey}: with the attested credential data (AAGUID, credential ID and
     * public key).
     */
    public static byte[] registrationAuthData(Passkey passkey, boolean userVerified) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeAuthDataHeader(out, passkey.getRpId(), flags(userVerified) | FLAG_AT);
        out.write(AAGUID, 0, AAGUID.length);
        byte[] credentialId = credentialId(passkey);
        out.write(credentialId.length >> 8);
        out.write(credentialId.length);
        out.write(credentialId, 0, credentialId.length);
        byte[] publicKey = cosePublicKey(passkey);
        out.write(publicKey, 0, publicKey.length);
        return out.toByteArray();
    }

    /**
     * Authenticator data for signing in, after the user agreed.
     */
    public static byte[] assertionAuthData(String rpId, boolean userVerified) {
        return assertionAuthData(rpId, true, userVerified);
    }

    /**
     * Authenticator data for signing in.
     *
     * @param userPresent Whether the user agreed. Only a security key's "silent" requests, which a browser uses to
     *                    find out whether a credential is there, are answered without asking.
     */
    public static byte[] assertionAuthData(String rpId, boolean userPresent, boolean userVerified) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeAuthDataHeader(out, rpId, flags(userVerified) & (userPresent ? 0xff : ~FLAG_UP));
        return out.toByteArray();
    }

    private static int flags(boolean userVerified) {
        // Passkeys are synced, so eligible for backup and backed up
        return FLAG_UP | FLAG_BE | FLAG_BS | (userVerified ? FLAG_UV : 0);
    }

    private static void writeAuthDataHeader(ByteArrayOutputStream out, String rpId, int flags) {
        byte[] rpIdHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
        out.write(rpIdHash, 0, rpIdHash.length);
        out.write(flags);
        // signature counter: always 0
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(0);
    }

    /**
     * The attestation object for {@code authData} without attestation (format {@code none}).
     */
    public static byte[] attestationObject(byte[] authData) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("fmt", "none");
        object.put("attStmt", Map.of());
        object.put("authData", authData);
        return Cbor.encode(object);
    }

    /**
     * The signature over {@code authData ‖ clientDataHash}, as WebAuthn encodes it for the passkey's algorithm: ASN.1
     * DER for ECDSA, which is deterministic (RFC 6979) so that it does not depend on the quality of the random number
     * generator; the PKCS#1 v1.5 signature for RSA; and the FIPS 204 signature for ML-DSA (pure, empty context).
     */
    public static byte[] sign(Passkey passkey, byte[] authData, byte[] clientDataHash) {
        PrivateKey key = privateKey(passkey);
        try {
            return switch (key.algorithm()) {
                case ES256 -> ecdsa(key, new SHA256Digest(), sha256(authData, clientDataHash));
                case ES384 -> {
                    SHA384Digest digest = new SHA384Digest();
                    digest.update(authData, 0, authData.length);
                    digest.update(clientDataHash, 0, clientDataHash.length);
                    byte[] hash = new byte[digest.getDigestSize()];
                    digest.doFinal(hash, 0);
                    yield ecdsa(key, new SHA384Digest(), hash);
                }
                case RS256 -> {
                    RSADigestSigner signer = new RSADigestSigner(new SHA256Digest());
                    signer.init(true, key.parameters());
                    signer.update(authData, 0, authData.length);
                    signer.update(clientDataHash, 0, clientDataHash.length);
                    yield signer.generateSignature();
                }
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
                    MLDSASigner signer = new MLDSASigner();
                    signer.init(true, new ParametersWithRandom(key.parameters(), new SecureRandom()));
                    signer.update(authData, 0, authData.length);
                    signer.update(clientDataHash, 0, clientDataHash.length);
                    yield signer.generateSignature();
                }
            };
        } catch (CryptoException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] ecdsa(PrivateKey key, Digest kDigest, byte[] hash) {
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(kDigest));
        signer.init(true, key.parameters());
        BigInteger[] rs = signer.generateSignature(hash);
        try {
            return new DERSequence(new ASN1Integer[]{new ASN1Integer(rs[0]), new ASN1Integer(rs[1])}).getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The algorithm of the passkey.
     *
     * @throws IllegalArgumentException if the private key is invalid
     */
    public static Algorithm algorithm(Passkey passkey) {
        return privateKey(passkey).algorithm();
    }

    /**
     * The public key as a COSE_Key (RFC 9053, RFC 9964): EC2 for ECDSA, RSA for RS256, AKP for ML-DSA.
     */
    public static byte[] cosePublicKey(Passkey passkey) {
        PrivateKey key = privateKey(passkey);
        AsymmetricKeyParameter publicKey = key.publicKey();
        Map<Long, Object> cose = new LinkedHashMap<>();
        switch (key.algorithm()) {
            case ES256, ES384 -> {
                ECPublicKeyParameters ec = (ECPublicKeyParameters) publicKey;
                int length = key.algorithm() == Algorithm.ES256 ? 32 : 48;
                cose.put(1L, 2L); // kty: EC2
                cose.put(3L, key.algorithm().cose); // alg
                cose.put(-1L, key.algorithm() == Algorithm.ES256 ? 1L : 2L); // crv: P-256 or P-384
                cose.put(-2L, BigIntegers.asUnsignedByteArray(length, ec.getQ().getAffineXCoord().toBigInteger()));
                cose.put(-3L, BigIntegers.asUnsignedByteArray(length, ec.getQ().getAffineYCoord().toBigInteger()));
            }
            case RS256 -> {
                RSAKeyParameters rsa = (RSAKeyParameters) publicKey;
                cose.put(1L, 3L); // kty: RSA
                cose.put(3L, key.algorithm().cose);
                cose.put(-1L, BigIntegers.asUnsignedByteArray(rsa.getModulus())); // n
                cose.put(-2L, BigIntegers.asUnsignedByteArray(rsa.getExponent())); // e
            }
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
                cose.put(1L, 7L); // kty: AKP
                cose.put(3L, key.algorithm().cose);
                cose.put(-1L, ((MLDSAPublicKeyParameters) publicKey).getEncoded()); // pub
            }
        }
        return Cbor.encode(cose);
    }

    /**
     * The public key as an X.509 SubjectPublicKeyInfo (DER), as WebAuthn's {@code getPublicKey()} returns it.
     */
    public static byte[] spkiPublicKey(Passkey passkey) {
        try {
            return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(privateKey(passkey).publicKey()).getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * A parsed private key.
     */
    private record PrivateKey(Algorithm algorithm, AsymmetricKeyParameter parameters) {
        AsymmetricKeyParameter publicKey() {
            if (parameters instanceof ECPrivateKeyParameters ec) {
                ECPoint q = ec.getParameters().getG().multiply(ec.getD()).normalize();
                return new ECPublicKeyParameters(q, ec.getParameters());
            } else if (parameters instanceof RSAPrivateCrtKeyParameters rsa) {
                return new RSAKeyParameters(false, rsa.getModulus(), rsa.getPublicExponent());
            } else {
                return ((MLDSAPrivateKeyParameters) parameters).getPublicKeyParameters();
            }
        }
    }

    /**
     * @throws IllegalArgumentException if the key is invalid or of an algorithm we don't support
     */
    private static PrivateKey privateKey(Passkey passkey) {
        byte[] bytes = fromBase64Url(passkey.getPrivateKey());
        try {
            if (bytes.length == ES256_PRIVATE_KEY_LENGTH) {
                return new PrivateKey(Algorithm.ES256, new ECPrivateKeyParameters(scalar(bytes, P256), P256));
            }
            AsymmetricKeyParameter key;
            try {
                key = PrivateKeyFactory.createKey(bytes);
            } catch (IOException | RuntimeException e) {
                throw new IllegalArgumentException("Invalid private key", e);
            }
            if (key instanceof ECPrivateKeyParameters ec &&
                ec.getParameters() instanceof ECNamedDomainParameters named &&
                named.getName().equals(SECObjectIdentifiers.secp384r1)) {
                return new PrivateKey(Algorithm.ES384,
                                      new ECPrivateKeyParameters(checkScalar(ec.getD(), P384), P384));
            }
            if (key instanceof RSAPrivateCrtKeyParameters rsa && rsa.getModulus().bitLength() >= 2048) {
                return new PrivateKey(Algorithm.RS256, rsa);
            }
            if (key instanceof MLDSAPrivateKeyParameters mlDsa) {
                for (Algorithm algorithm : Algorithm.values()) {
                    if (mlDsa.getParameters().equals(algorithm.mlDsaParameters())) {
                        return new PrivateKey(algorithm, mlDsa);
                    }
                }
            }
            throw new IllegalArgumentException("Unsupported private key");
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static BigInteger scalar(byte[] bytes, ECNamedDomainParameters curve) {
        return checkScalar(BigIntegers.fromUnsignedByteArray(bytes), curve);
    }

    private static BigInteger checkScalar(BigInteger d, ECNamedDomainParameters curve) {
        if (d.signum() == 0 || d.compareTo(curve.getN()) >= 0) {
            throw new IllegalArgumentException("Invalid private key");
        }
        return d;
    }

    public static byte[] credentialId(Passkey passkey) {
        return fromBase64Url(passkey.getCredentialId());
    }

    public static byte[] userHandle(Passkey passkey) {
        return fromBase64Url(passkey.getUserHandle());
    }

    public static byte[] sha256(byte[]... parts) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
        for (byte[] part : parts) {
            digest.update(part);
        }
        return digest.digest();
    }

    public static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Decodes base64url with or without padding.
     *
     * @throws IllegalArgumentException if the text is not base64url
     */
    public static byte[] fromBase64Url(String text) {
        return Base64.getUrlDecoder().decode(text);
    }
}
