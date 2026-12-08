package at.yawk.password.client;

import at.yawk.password.AuthProtocol;
import at.yawk.password.HashUtil;
import at.yawk.password.PlatformDependent;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jetbrains.annotations.Nullable;

/**
 * The HTTP side of the client: the requests of the protocol in SPEC.md, signed with a {@link KeyMaterial}.
 *
 * @author yawkat
 */
@Slf4j
class DatabaseClient {
    /**
     * Same as the server's request limit: a larger response is not a database.
     */
    static final int MAX_RESPONSE_SIZE = 4 * 1024 * 1024;

    /**
     * Base URL without trailing slash: the signature covers the path, which must be what the server sees.
     */
    private final String url;
    /**
     * Path prefix of the vault, {@code ""} or {@link AuthProtocol#TOTP_VAULT_PREFIX}. Part of the signed path.
     */
    private final String pathPrefix;

    /**
     * Without timeouts, a half-open connection (e.g. after switching networks) would block forever, and with it the
     * operation holding the unlocked database.
     */
    int connectTimeoutMillis = 15_000;
    int readTimeoutMillis = 60_000;

    /**
     * Difference between the server clock and ours, learned from a response rejected for its timestamp.
     */
    private volatile long clockOffsetMillis = 0;
    /**
     * The protocol version of the server's registration, from {@link #getInstallSalt}: requests are signed for it.
     * Before that, and while the server has no registration, the version we register with.
     */
    private volatile int version = AuthProtocol.VERSION_HYBRID;
    /**
     * Whether {@link #version} is the server's, rather than our guess. It is not if the load could not reach the
     * server, and the first signed request asks for it.
     */
    private volatile boolean versionKnown = false;

    DatabaseClient(String url) {
        this(url, "");
    }

    DatabaseClient(String url, String pathPrefix) {
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        this.url = url;
        this.pathPrefix = pathPrefix;
    }

    /**
     * @return The install salt, or {@code null} if the server has no registration yet.
     */
    @Nullable
    byte[] getInstallSalt() throws IOException {
        byte[] response;
        try {
            response = send("GET", pathPrefix + "/salt", null, null).body;
        } catch (FileNotFoundException e) {
            return null;
        }
        if (response.length != AuthProtocol.SALT_RESPONSE_LENGTH) {
            throw new IOException("Invalid salt response");
        }
        if (response[0] != AuthProtocol.VERSION_ED25519 && response[0] != AuthProtocol.VERSION_HYBRID) {
            throw new IOException("Unsupported protocol version " + response[0] + ", update the client");
        }
        version = response[0];
        versionKnown = true;
        byte[] salt = new byte[AuthProtocol.SALT_LENGTH];
        System.arraycopy(response, 1, salt, 0, salt.length);
        return salt;
    }

    /**
     * Register the keys on a server that has no registration yet.
     *
     * @throws IOException if that fails, e.g. with 403 because the server is registered already
     */
    void register(KeyMaterial keys) throws IOException {
        String path = pathPrefix + "/register";
        Response response = send("PUT", path, null, keys.registration(AuthProtocol.VERSION_HYBRID), 400);
        if (response.status == 400) {
            // A server that predates version 2 only takes a version 1 registration. A later load upgrades it, once the
            // server is updated.
            log.warn("The server refused a registration of version 2, registering version 1. Update the server.");
            send("PUT", path, null, keys.registration(AuthProtocol.VERSION_ED25519));
            version = AuthProtocol.VERSION_ED25519;
        } else {
            version = AuthProtocol.VERSION_HYBRID;
        }
        versionKnown = true;
    }

    /**
     * Whether the server's registration (as of {@link #getInstallSalt}) is of {@link AuthProtocol#VERSION_ED25519},
     * which {@link #upgrade} replaces.
     */
    boolean needsUpgrade() {
        return version == AuthProtocol.VERSION_ED25519;
    }

    /**
     * Replace a {@link AuthProtocol#VERSION_ED25519} registration with the {@link AuthProtocol#VERSION_HYBRID} one of
     * the same keys. The request is signed with the old version; from then on, requests are signed with both keys.
     */
    void upgrade(KeyMaterial keys) throws IOException {
        try {
            sendSigned("PUT", pathPrefix + "/upgrade", keys, keys.registration(AuthProtocol.VERSION_HYBRID));
        } catch (IOException e) {
            // 409: another device upgraded it since we read the version, or our own upgrade went through but its
            // response was lost
            if (refreshVersion(keys) && version == AuthProtocol.VERSION_HYBRID) {
                return;
            }
            throw e;
        }
        version = AuthProtocol.VERSION_HYBRID;
    }

    /**
     * @throws FileNotFoundException if the server has no database yet
     */
    byte[] getDatabase(KeyMaterial keys) throws IOException {
        return sendSigned("GET", pathPrefix + "/db", keys, null);
    }

    void putDatabase(KeyMaterial keys, byte[] data) throws IOException {
        sendSigned("PUT", pathPrefix + "/db", keys, data);
    }

    private byte[] sendSigned(String method, String path, KeyMaterial keys, @Nullable byte[] body) throws IOException {
        if (!versionKnown) {
            // e.g. a save after a load that could not reach the server: sign for the version the server has. Without
            // a registration, register will tell.
            getInstallSalt();
        }
        Response response = sendSignedOnce(method, path, keys, body);
        if (response.status == 403) {
            int signedVersion = version;
            if (refreshVersion(keys) && version != signedVersion) {
                // The registration was upgraded since we read its version, e.g. by another device: sign for the new
                // one. The server doesn't count a signature of the wrong version as a failed one.
                log.info("The server's protocol version changed to {}, retrying", version);
                response = sendSignedOnce(method, path, keys, body);
            }
        }
        if (response.status == 403) {
            throw httpError(403, method, path);
        }
        return response.body;
    }

    private Response sendSignedOnce(String method, String path, KeyMaterial keys, @Nullable byte[] body)
            throws IOException {
        Response response = send(method, path, keys, body, 403);
        if (response.status == 401 && response.serverDate != 0) {
            // our clock is off. Retry once with the server's
            clockOffsetMillis = response.serverDate - System.currentTimeMillis();
            log.info("Server rejected the request timestamp, retrying with a clock offset of {} ms",
                     clockOffsetMillis);
            response = send(method, path, keys, body, 403);
        }
        if (response.status == 401) {
            throw new IOException("Server returned HTTP response code: 401 (clock out of sync?) for " + path);
        }
        return response;
    }

    /**
     * Read the server's protocol version again.
     *
     * @return whether it could be read, for the registration of {@code keys} (not of a vault that was reset since)
     */
    private boolean refreshVersion(KeyMaterial keys) {
        try {
            byte[] salt = getInstallSalt();
            return salt != null && keys.hasInstallSalt(salt);
        } catch (IOException e) {
            log.debug("Could not read the protocol version", e);
            return false;
        }
    }

    /**
     * The exception for an error status, worded like that of {@link HttpURLConnection}: the apps look for
     * "response code: 403" to tell a wrong password.
     */
    private IOException httpError(int status, String method, String path) {
        return new IOException("Server returned HTTP response code: " + status + " for URL: " + url + path +
                               " (" + method + ")");
    }

    /**
     * @param returnedErrors Error statuses that are returned (with a {@code null} body) rather than thrown
     */
    private Response send(String method, String path, @Nullable KeyMaterial keys, @Nullable byte[] body,
                          int... returnedErrors) throws IOException {
        log.debug("{} {}", method, path);

        URL url = new URL(this.url + path);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(connectTimeoutMillis);
        connection.setReadTimeout(readTimeoutMillis);
        connection.setRequestMethod(method);
        // A redirect is an error (below). Following one would also send the signed header to the redirect target,
        // which could replay it to the real server.
        connection.setInstanceFollowRedirects(false);
        if (keys != null) {
            long timestamp = System.currentTimeMillis() + clockOffsetMillis;
            String nonce = PlatformDependent.printHexBinary(HashUtil.generateRandomBytes(AuthProtocol.NONCE_LENGTH));
            int version = this.version;
            byte[] signature = keys.sign(version, AuthProtocol.signingInput(
                    version, timestamp, nonce, method, path, body == null ? new byte[0] : body));
            connection.setRequestProperty(AuthProtocol.AUTH_HEADER, timestamp + " " + nonce + " " +
                                                                    AuthProtocol.encodeSignature(version, signature));
        }
        if (body != null) {
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode(body.length);
            try (OutputStream out = connection.getOutputStream()) {
                out.write(body);
            }
        }
        int status = connection.getResponseCode();
        // a 401 for an unsigned request (e.g. from an authenticating proxy) is an error like any other, below
        if (status == 401 && keys != null) {
            return new Response(status, connection.getHeaderFieldDate("Date", 0), null);
        }
        for (int returned : returnedErrors) {
            if (status == returned) {
                return new Response(status, 0, null);
            }
        }
        // error codes are thrown by getInputStream (404 as FileNotFoundException), but other non-2xx responses such
        // as an unfollowed http -> https redirect would otherwise be returned as if they were data
        if (status < 400 && status / 100 != 2) {
            throw new IOException("Unexpected HTTP status " + status + " for " + method + " " + url +
                                  (connection.getHeaderField("Location") == null ?
                                          "" : " (redirect to " + connection.getHeaderField("Location") + ")"));
        }
        try (InputStream in = connection.getInputStream();
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {

            byte[] buf = new byte[4096];
            int len;
            while ((len = in.read(buf)) >= 0) {
                if (out.size() + len > MAX_RESPONSE_SIZE) {
                    throw new IOException("Response too large for " + method + " " + url);
                }
                out.write(buf, 0, len);
            }
            return new Response(status, 0, out.toByteArray());
        }
    }

    @RequiredArgsConstructor
    private static final class Response {
        final int status;
        /**
         * Value of the {@code Date} header of a 401, or 0.
         */
        final long serverDate;
        /**
         * {@code null} for an error status
         */
        final byte[] body;
    }
}
