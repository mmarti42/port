package org.apache.ranger.authz.remote;

import org.apache.ranger.authz.api.RangerAuthzException;
import org.apache.ranger.authz.model.*;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.apache.ranger.authz.model.RangerAuthzResult.AccessDecision.*;
import static org.junit.jupiter.api.Assertions.*;

/** Exercise the released Java HTTP client against an independent Go PDP process. */
public class GoRemoteClient {
    private static final String RESOURCE = "table:analytics/public/orders";
    private static final RangerAccessContext CONTEXT = new RangerAccessContext("greenplum", "gpdb_dev");

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        Path store = dir.resolve("loopback.p12");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(store)) {
            keys.load(in, "changeit".toCharArray());
        }
        var cert = keys.getCertificate("local");
        var key = (PrivateKey) keys.getKey("local", "changeit".toCharArray());
        pem(dir.resolve("cert.pem"), "CERTIFICATE", cert.getEncoded());
        pem(dir.resolve("key.pem"), "PRIVATE KEY", key.getEncoded());
        pem(dir.resolve("public.pem"), "PUBLIC KEY", cert.getPublicKey().getEncoded());
        jwt(dir.resolve("token"), key);
        int port;
        try (var reservation = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = reservation.getLocalPort();
        }
        var server = new ProcessBuilder(args[1], "-service", "gpdb_dev", "-policies", args[2],
                "-listen", "127.0.0.1:" + port, "-tls-cert", dir.resolve("cert.pem").toString(),
                "-tls-key", dir.resolve("key.pem").toString(), "-jwt-public-key", dir.resolve("public.pem").toString(),
                "-authn", "jwt,header", "-delegates", "sql-worker").inheritIO().start();
        try {
            awaitListen(server, port);
            verify("https://127.0.0.1:" + port, store, dir.resolve("token"));
        } finally {
            server.destroy();
            if (!server.waitFor(5, TimeUnit.SECONDS)) { server.destroyForcibly().waitFor(); }
        }
    }

    private static void verify(String url, Path store, Path token) throws Exception {
        var props = new Properties();
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_URL, url);
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_SSL_TRUSTSTORE_FILE, store.toString());
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_SSL_TRUSTSTORE_PASSWORD, "changeit");
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_SSL_TRUSTSTORE_TYPE, "PKCS12");
        var header = (Properties) props.clone();
        header.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_AUTH_TYPE, "header");
        header.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_AUTH_HEADER_PREFIX + "X-Remote-User", "sql-worker");
        var client = new RangerRemoteAuthorizer(header);
        client.init();
        try {
            assertPermit(client.authorize(single("alice")));
            var multi = client.authorize(new RangerMultiAuthzRequest("batch", new RangerUserInfo("alice"),
                    List.of(access("select"), access("insert")), CONTEXT));
            assertEquals("batch", multi.getRequestId());
            assertEquals(PARTIAL, multi.getDecision());
            assertEquals(List.of(ALLOW, DENY), multi.getAccesses().stream().map(RangerAuthzResult::getDecision).toList());
            var acl = client.getResourcePermissions(new RangerResourcePermissionsRequest("acl", resource(), CONTEXT));
            assertEquals(RESOURCE, acl.getResource().getName());
            assertEquals(ALLOW, acl.getUsers().get("alice").get("select").getAccess().getDecision());
            assertEquals(DENY, acl.getUsers().get("alice").get("insert").getAccess().getDecision());
        } finally {
            client.close();
        }
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_AUTH_TYPE, "jwt");
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_AUTH_JWT_SOURCE, "file");
        props.setProperty(RangerRemoteAuthzConfig.PROP_REMOTE_AUTH_JWT_FILE, token.toString());
        client = new RangerRemoteAuthorizer(props);
        client.init();
        try {
            assertPermit(client.authorize(single("alice")));
            RangerRemoteAuthorizer authenticated = client;
            var failure = assertThrows(RangerAuthzException.class, () -> authenticated.authorize(single("bob")));
            assertTrue(failure.getMessage().contains("403"), failure.getMessage());
            assertTrue(failure.getMessage().contains("alice is not authorized"), failure.getMessage());
        } finally {
            client.close();
        }
        System.out.println("REMOTE_GO: 5/5 HTTPS/header, multi, permissions, JWT file, 403 message");
    }

    private static void assertPermit(RangerAuthzResult result) {
        assertEquals("single", result.getRequestId());
        assertEquals(ALLOW, result.getDecision());
        var access = result.getPermissions().get("select").getAccess();
        assertEquals(ALLOW, access.getDecision());
        assertEquals(101L, access.getPolicy().getId());
        assertEquals(7L, access.getPolicy().getVersion());
    }

    private static RangerAuthzRequest single(String user) {
        return new RangerAuthzRequest("single", new RangerUserInfo(user), access("select"), CONTEXT);
    }

    private static RangerResourceInfo resource() {
        var resource = new RangerResourceInfo();
        resource.setName(RESOURCE);
        return resource;
    }

    private static RangerAccessInfo access(String operation) {
        return new RangerAccessInfo(resource(), "QUERY", Set.of(operation));
    }

    private static void awaitListen(Process process, int port) throws Exception {
        for (int i = 0; i < 200 && process.isAlive(); i++) {
            try (var socket = new Socket()) {
                socket.connect(new InetSocketAddress("127.0.0.1", port), 100);
                return;
            } catch (java.io.IOException waiting) {
                Thread.sleep(50);
            }
        }
        throw new IllegalStateException("Go PDP did not start");
    }

    private static void pem(Path file, String kind, byte[] bytes) throws Exception {
        var base64 = Base64.getMimeEncoder(64, new byte[]{10});
        Files.writeString(file, "-----BEGIN " + kind + "-----\n" + base64.encodeToString(bytes) +
                "\n-----END " + kind + "-----\n");
    }

    private static void jwt(Path file, PrivateKey key) throws Exception {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        long expires = Instant.now().plusSeconds(600).getEpochSecond();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        String payload = "{\"sub\":\"alice\",\"exp\":" + expires + "}";
        String content = encoder.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "." +
                encoder.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        var signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(content.getBytes(StandardCharsets.US_ASCII));
        Files.writeString(file, "# loopback test\n" + content + "." + encoder.encodeToString(signature.sign()) + "\n");
    }
}
