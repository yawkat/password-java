package at.yawk.password.client;

import at.yawk.password.AuthProtocol;
import at.yawk.password.HashUtil;
import at.yawk.password.model.DecryptedBlob;
import at.yawk.password.model.SchemaVersions;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import lombok.experimental.UtilityClass;
import org.jetbrains.annotations.Nullable;

/**
 * The encrypted database format, see SPEC.md:
 * {@code "PWDB" ‖ version ‖ install salt ‖ blob salt ‖ nonce ‖ AES-256-GCM(len ‖ payload ‖ padding)}, with the header
 * as associated data. The key is derived from the {@link KeyMaterial} and the random blob salt, so every blob has its
 * own key.
 *
 * @author yawkat
 */
@UtilityClass
class BlobCodec {
    private static final int TAG_BITS = 128;
    /**
     * The plaintext is padded to a multiple of this, so the blob size only roughly reveals the database size.
     */
    static final int PADDING = 4096;
    /**
     * First byte of a payload with the schema versions header. A payload without it, written before the header
     * existed, is the JSON alone, which always starts with <code>{</code>.
     */
    static final byte VERSIONS_MARKER = 1;
    private static final int VERSIONS_HEADER_LENGTH = 5;

    static byte[] encrypt(ObjectMapper objectMapper, KeyMaterial keys, DecryptedBlob<?> msg) throws Exception {
        if (msg.getMinReaderVersion() < 0 || msg.getMinReaderVersion() > 0xffff ||
            msg.getMinWriterVersion() < 0 || msg.getMinWriterVersion() > 0xffff) {
            throw new IllegalArgumentException("Schema versions out of range");
        }
        byte[] json = objectMapper.writeValueAsBytes(msg);
        byte[] payload = ByteBuffer.allocate(VERSIONS_HEADER_LENGTH + json.length)
                .put(VERSIONS_MARKER)
                .putShort((short) msg.getMinReaderVersion())
                .putShort((short) msg.getMinWriterVersion())
                .put(json)
                .array();
        try {
            return encryptPayload(keys, payload);
        } finally {
            Arrays.fill(json, (byte) 0);
            Arrays.fill(payload, (byte) 0);
        }
    }

    /**
     * Encrypt a payload as it is, e.g. one of another format, for tests.
     */
    static byte[] encryptPayload(KeyMaterial keys, byte[] payload) throws Exception {
        ByteBuffer header = ByteBuffer.allocate(AuthProtocol.BLOB_HEADER_LENGTH);
        header.put(AuthProtocol.BLOB_MAGIC);
        header.put((byte) AuthProtocol.BLOB_VERSION);
        header.put(keys.getInstallSalt());
        byte[] blobSalt = HashUtil.generateRandomBytes(AuthProtocol.BLOB_SALT_LENGTH);
        header.put(blobSalt);
        byte[] nonce = HashUtil.generateRandomBytes(AuthProtocol.BLOB_NONCE_LENGTH);
        header.put(nonce);

        int paddedLength = (4 + payload.length + PADDING - 1) / PADDING * PADDING;
        byte[] plaintext = ByteBuffer.allocate(paddedLength).putInt(payload.length).put(payload).array();
        byte[] key = keys.containerKey(blobSalt);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(header.array());
            byte[] ciphertext = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(header.capacity() + ciphertext.length)
                    .put(header.array())
                    .put(ciphertext)
                    .array();
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * @return The install salt of a blob in this format, or {@code null} if it is not one (e.g. a legacy blob).
     */
    @Nullable
    static byte[] installSalt(byte[] blob) {
        if (blob.length < AuthProtocol.BLOB_HEADER_LENGTH ||
            !Arrays.equals(Arrays.copyOf(blob, AuthProtocol.BLOB_MAGIC.length), AuthProtocol.BLOB_MAGIC)) {
            return null;
        }
        return Arrays.copyOfRange(blob, AuthProtocol.BLOB_INSTALL_SALT_OFFSET,
                                  AuthProtocol.BLOB_INSTALL_SALT_OFFSET + AuthProtocol.SALT_LENGTH);
    }

    /**
     * @param known The schema versions of the vault that this client knows: data of a newer reader version is refused,
     * data of a newer writer version is read leniently, skipping what this client doesn't know
     * @throws UnreadableDatabaseException if the data is of a newer reader version, or doesn't match the schema
     */
    static <T> DecryptedBlob<T> decrypt(ObjectMapper objectMapper, KeyMaterial keys, byte[] blob, Class<T> dataClass,
                                        SchemaVersions known) throws Exception {
        byte[] installSalt = installSalt(blob);
        if (installSalt == null || blob.length < AuthProtocol.BLOB_HEADER_LENGTH + TAG_BITS / 8) {
            throw new Exception("Invalid database: bad header");
        }
        if (blob[AuthProtocol.BLOB_MAGIC.length] != AuthProtocol.BLOB_VERSION) {
            throw new Exception("Invalid database: unsupported version " + blob[AuthProtocol.BLOB_MAGIC.length]);
        }
        if (!keys.hasInstallSalt(installSalt)) {
            throw new IllegalArgumentException("Keys are for a different install salt");
        }
        ByteBuffer header = ByteBuffer.wrap(blob, 0, AuthProtocol.BLOB_HEADER_LENGTH);
        header.position(AuthProtocol.BLOB_INSTALL_SALT_OFFSET + AuthProtocol.SALT_LENGTH);
        byte[] blobSalt = new byte[AuthProtocol.BLOB_SALT_LENGTH];
        header.get(blobSalt);
        byte[] nonce = new byte[AuthProtocol.BLOB_NONCE_LENGTH];
        header.get(nonce);

        byte[] key = keys.containerKey(blobSalt);
        byte[] plaintext = null;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(blob, 0, AuthProtocol.BLOB_HEADER_LENGTH);
            try {
                plaintext = cipher.doFinal(blob, AuthProtocol.BLOB_HEADER_LENGTH,
                                           blob.length - AuthProtocol.BLOB_HEADER_LENGTH);
            } catch (AEADBadTagException e) {
                throw new WrongPasswordException();
            }
            // authenticated, so a bad length is a bug on the writing side rather than an attack
            int length = ByteBuffer.wrap(plaintext).getInt();
            if (length < 0 || length > plaintext.length - 4) {
                throw new Exception("Invalid database: bad length");
            }
            int minReaderVersion = 0;
            int minWriterVersion = 0;
            int jsonOffset = 4;
            int jsonLength = length;
            if (length >= VERSIONS_HEADER_LENGTH && plaintext[4] == VERSIONS_MARKER) {
                ByteBuffer versions = ByteBuffer.wrap(plaintext, 5, 4);
                minReaderVersion = Short.toUnsignedInt(versions.getShort());
                minWriterVersion = Short.toUnsignedInt(versions.getShort());
                jsonOffset += VERSIONS_HEADER_LENGTH;
                jsonLength -= VERSIONS_HEADER_LENGTH;
            } else if (length == 0 || plaintext[4] != '{') {
                // a header of a later format
                throw new UnreadableDatabaseException("unknown payload format");
            }
            if (minReaderVersion > known.getReader()) {
                throw new UnreadableDatabaseException("reader version " + minReaderVersion);
            }
            ObjectReader reader = objectMapper.readerFor(decryptedType(objectMapper, dataClass));
            if (isNewerWriter(minWriterVersion, known)) {
                // read-only (see VaultClient): show what this client knows
                reader = reader.without(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                        .with(DeserializationFeature.READ_UNKNOWN_ENUM_VALUES_AS_NULL);
            }
            DecryptedBlob<T> decrypted;
            try {
                decrypted = reader.readValue(plaintext, jsonOffset, jsonLength);
            } catch (IOException e) {
                throw new UnreadableDatabaseException(e);
            }
            decrypted.setMinReaderVersion(minReaderVersion);
            decrypted.setMinWriterVersion(minWriterVersion);
            return decrypted;
        } finally {
            Arrays.fill(key, (byte) 0);
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    /**
     * Whether a client of a newer writer version saved a blob of {@code minWriterVersion}: this one reads it leniently,
     * and must not save it, since that would drop what it skipped.
     */
    static boolean isNewerWriter(int minWriterVersion, SchemaVersions known) {
        return minWriterVersion > known.getWriter();
    }

    static JavaType decryptedType(ObjectMapper objectMapper, Class<?> dataClass) {
        return objectMapper.getTypeFactory().constructParametricType(DecryptedBlob.class, dataClass);
    }
}
