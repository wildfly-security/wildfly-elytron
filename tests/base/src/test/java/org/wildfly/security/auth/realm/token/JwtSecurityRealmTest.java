/*
 * JBoss, Home of Professional Open Source.
 * Copyright 2016 Red Hat, Inc., and individual contributors
 * as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.wildfly.security.auth.realm.token;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.wildfly.security.realm.token.test.util.JwkTestUtil.createRsaJwk;
import static org.wildfly.security.realm.token.test.util.JwkTestUtil.jwksToJson;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createClaims;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createJwt;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createRsaJwk;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createTokenDispatcher;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.jwksToJson;

import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;

import mockit.integration.junit4.JMockit;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.QueueDispatcher;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.wildfly.common.bytes.ByteStringBuilder;
import org.wildfly.common.iteration.ByteIterator;
import org.wildfly.security.auth.principal.NamePrincipal;
import org.wildfly.security.auth.realm.token.validator.JwtValidator;
import org.wildfly.security.auth.server.RealmIdentity;
import org.wildfly.security.auth.server.RealmUnavailableException;
import org.wildfly.security.auth.server.SecurityRealm;
import org.wildfly.security.authz.Attributes;
import org.wildfly.security.evidence.BearerTokenEvidence;
import org.wildfly.security.evidence.EllipticCurveTokenEvidence;
import org.wildfly.security.evidence.Evidence;
import org.wildfly.security.pem.Pem;
import org.wildfly.security.realm.token.test.util.RsaJwk;
import org.wildfly.security.ssl.SSLContextBuilder;
import org.wildfly.security.x500.cert.SelfSignedX509CertificateAndSigningKey;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jose.PlainObject;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;

/**
 * @author <a href="mailto:psilva@redhat.com">Pedro Igor</a>
 */
// dependent on wildfly-security-ssl
@RunWith(JMockit.class)
public class JwtSecurityRealmTest {

    private static final MockWebServer server = new MockWebServer();
    private static final MockWebServer nonTlsServer = new MockWebServer();
    private static int serverPort;
    private static int nonTlsServerPort;

    private static final String CA_JKS_LOCATION = "./target/test-classes/jwt/ca/jks/";
    private static char[] PASSWORD = "password".toCharArray();

    private static KeyPair keyPair1;
    private static KeyPair keyPair2;
    private static KeyPair keyPair3;


    private static RsaJwk jwk1 = new RsaJwk();
    private static RsaJwk jwk2 = new RsaJwk();
    private static RsaJwk jwk3 = new RsaJwk();

    private static File trustStoreFile;

    private static String jwksResponse;

    @BeforeClass
    public static void setup() throws GeneralSecurityException, IOException {
        System.setProperty("wildfly.config.url", JwtSecurityRealmTest.class.getResource("wildfly-jwt-test-config.xml").toExternalForm());

        keyPair1 = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        jwk1 = createRsaJwk(keyPair1, "1");

        keyPair2 = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        jwk2 = createRsaJwk(keyPair2, "2");

        keyPair3 = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        jwk3 = createRsaJwk(keyPair3, "3");

        JsonObject jwks = jwksToJson(jwk1, jwk2);

        File dir = new File(CA_JKS_LOCATION);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        trustStoreFile = new File(CA_JKS_LOCATION + "ca.truststore");
        if (trustStoreFile.exists()) trustStoreFile.delete();

        KeyStore mockKeyStore = KeyStore.getInstance("JKS");
        KeyStore trustStore = KeyStore.getInstance("JKS");
        mockKeyStore.load(null, null);
        trustStore.load(null, null);

        String alg = KeyManagerFactory.getDefaultAlgorithm();

        SelfSignedX509CertificateAndSigningKey issuerSelfSignedX509CertificateAndSigningKey = SelfSignedX509CertificateAndSigningKey.builder()
                .setDn(new X500Principal("CN=localhost, ST=Elytron, C=UK, EMAILADDRESS=elytron@wildfly.org, O=Root Certificate Authority"))
                .setKeyAlgorithmName("RSA")
                .setSignatureAlgorithmName("SHA256withRSA")
                .addExtension(false, "BasicConstraints", "CA:true,pathlen:2147483647")
                .build();

        X509Certificate issuerCertificate = issuerSelfSignedX509CertificateAndSigningKey.getSelfSignedCertificate();

        mockKeyStore.setKeyEntry("ca", issuerSelfSignedX509CertificateAndSigningKey.getSigningKey(), PASSWORD, new X509Certificate[]{issuerCertificate});

        trustStore.setCertificateEntry("ca", issuerCertificate);
        trustStore.store(new FileOutputStream(trustStoreFile), PASSWORD);

        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(alg);
        keyManagerFactory.init(mockKeyStore, PASSWORD);

        X509ExtendedKeyManager keyManager = null;
        for (KeyManager km : keyManagerFactory.getKeyManagers()) {
            if (km instanceof X509ExtendedKeyManager) {
                keyManager = X509ExtendedKeyManager.class.cast(km);
                break;
            }
        }

        SSLContext sslContext = new SSLContextBuilder().setKeyManager(keyManager).build().create();

        jwksResponse = jwks.toString();

        server.useHttps(sslContext.getSocketFactory(), false);
        server.setDispatcher(createTokenDispatcher(jwksResponse));
        nonTlsServer.setDispatcher(createTokenDispatcher(jwksResponse));
        server.start();
        serverPort = server.getPort();
        nonTlsServer.start();
        nonTlsServerPort = nonTlsServer.getPort();
    }

    @AfterClass
    public static void cleanup() throws IOException {
        server.shutdown();
        nonTlsServer.shutdown();
    }

    @Test
    public void testChangedKeys() throws Exception {
        QueueDispatcher dispatcher = new QueueDispatcher();
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk1).toString()));
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk1).toString()));
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk2).toString()));
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk2).toString()));
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk3.setKid("1")).toString()));
        dispatcher.enqueueResponse(new MockResponse().setBody(jwksToJson(jwk3).toString()));
        jwk3.setKid("3");
        server.setDispatcher(dispatcher);

        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", new URI("https://localhost:" + serverPort)));
        BearerTokenEvidence evidence3 = new BearerTokenEvidence(createJwt(keyPair3, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(0) //refresh jwks every time
                        .setJkuMinTimeBetweenRequests(0)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence1);
        assertIdentityNotExist(securityRealm, evidence2);
        assertIdentityExist(securityRealm, evidence2);
        assertIdentityNotExist(securityRealm, evidence3);
        assertIdentityExist(securityRealm, evidence3);
        assertIdentityNotExist(securityRealm, evidence1);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testNewRotationKeys() throws Exception {
        // set the jku url only with key 1
        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk1).toString()));

        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L) // 60s of cache
                        .setJkuMinTimeBetweenRequests(0) // no time betweeen requests
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        // key 1 should exist
        assertIdentityExist(securityRealm, evidence1);

        // add a new key 2 to the url using normal response
        server.setDispatcher(createTokenDispatcher(jwksResponse));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", new URI("https://localhost:" + serverPort)));

        // key 1 and 2 should exist now because time between requests is 0
        assertIdentityExist(securityRealm, evidence1);
        assertIdentityExist(securityRealm, evidence2);
    }

    @Test
    public void testNewRotationKeysTimeBetweenRequests() throws Exception {
        // set the jku url only with key 1
        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk1).toString()));

        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L) // 60s of cache
                        .setJkuMinTimeBetweenRequests(10000) // 10s between calls
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        // key 1 should exist
        assertIdentityExist(securityRealm, evidence1);

        // add a new key 2 to the url using normal response
        server.setDispatcher(createTokenDispatcher(jwksResponse));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", new URI("https://localhost:" + serverPort)));

        // Same result because the minimum time between request avoids the call
        assertIdentityExist(securityRealm, evidence1);
        assertIdentityNotExist(securityRealm, evidence2);
    }

    @Test
    public void testMultipleTokenTypes() throws Exception {
        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair3, 60, -1, "1", null));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair3, 60, -1, "2", null));
        BearerTokenEvidence evidence3 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "1", null));

        BearerTokenEvidence evidence4 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", new URI("https://localhost:" + serverPort)));
        BearerTokenEvidence evidence5 = new BearerTokenEvidence(createJwt(keyPair3, 60, -1, "2", new URI("https://localhost:" + serverPort)));
        BearerTokenEvidence evidence6 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        BearerTokenEvidence evidence7 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "3", null));
        BearerTokenEvidence evidence8 = new BearerTokenEvidence(createJwt(keyPair3, 60, -1));
        BearerTokenEvidence evidence9 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));

        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("1", keyPair3.getPublic());

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .publicKeys(namedKeys)
                        .publicKey(keyPair3.getPublic())
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true)
                        .build())
                .build();

        assertIdentityExist(securityRealm, evidence1);
        assertIdentityNotExist(securityRealm, evidence2);
        assertIdentityNotExist(securityRealm, evidence3);
        assertIdentityExist(securityRealm, evidence4);
        assertIdentityNotExist(securityRealm, evidence5);
        assertIdentityNotExist(securityRealm, evidence6);
        assertIdentityNotExist(securityRealm, evidence7);
        assertIdentityExist(securityRealm, evidence8);
        assertIdentityNotExist(securityRealm, evidence9);
    }

    @Test
    public void testUnsecuredJkuEndpoint() throws Exception {
        checkIdentityDoesNotExist("1", nonTlsServerPort);
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + nonTlsServerPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + nonTlsServerPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

    }

    @Test
    public void testKid() throws Exception {
        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", null));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", null));
        BearerTokenEvidence evidence3 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "3", null));

        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("1", keyPair1.getPublic());
        namedKeys.put("2", keyPair2.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKeys(namedKeys)
                        .build())
                .build();

        assertIdentityExist(securityRealm, evidence1);
        assertIdentityExist(securityRealm, evidence2);
        assertIdentityNotExist(securityRealm, evidence3);

    }

    @Test
    public void testStoppedJkuEndpoint() throws Exception {
        server.setDispatcher(createOneTimeDispatcher(jwksResponse)); //Server will provide the keys only once

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(0) //Keys will be downloaded on every request
                        .setJkuMinTimeBetweenRequests(0)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);

        int requestsBefore = server.getRequestCount();
        assertIdentityNotExist(securityRealm, evidence);
        assertTrue(server.getRequestCount() > requestsBefore);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testJkuEndpointFailureWithNoCachedKeys() throws Exception {
        Dispatcher alwaysFail = new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                return new MockResponse().setResponseCode(HttpsURLConnection.HTTP_NOT_FOUND);
            }
        };
        server.setDispatcher(alwaysFail);

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(0)
                        .setJkuMinTimeBetweenRequests(0)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testJkuMultipleKeys() throws Exception {
        BearerTokenEvidence evidence1 = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "2", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence1);
        assertIdentityExist(securityRealm, evidence2);
    }

    @Test
    public void testInvalidJku() throws Exception {
        checkIdentityDoesNotExist("1", 80);
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:80")));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:80")
                        .useSslContext(sslContext).useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

    }

    @Test
    public void testInvalidKid() throws Exception {
        checkIdentityDoesNotExist("badkid", serverPort);
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "badkid", new URI("https://localhost:" + serverPort)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

    }

    @Test
    public void testUsingGeneratedPublicKey() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();

        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKey(publicKeyPem.toArray()).build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(createJwt(keyPair, 10, 0)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testEmptyConfiguration() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();

        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder().build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(createJwt(keyPair, 10, 0)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testWithMultipleAudience() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("third-app", "another-app-valid", "my-app")
                        .publicKey(keyPair.getPublic()).build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(createJwt(keyPair)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testInvalidSignature() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair));
        KeyPair anotherKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKey(anotherKeyPair.getPublic()).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testInvalidIssuer() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("different-issuer")
                        .audience("my-app-valid")
                        .publicKey(keyPair.getPublic()).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testInvalidAudience() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("different-audience")
                        .publicKey(keyPair.getPublic()).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testTokenExpired() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair, -1));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("different-audience")
                        .publicKey(keyPair.getPublic()).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testTokenNotBefore() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair, 10, 10));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("different-audience")
                        .publicKey(keyPair.getPublic()).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testUnsecuredJwt() throws Exception {
        PlainObject plainObject = new PlainObject(new PlainHeader(), new Payload(createClaims(10, 0).build().toString()));
        BearerTokenEvidence evidence = new BearerTokenEvidence(plainObject.serialize());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid").build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(evidence);

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    /**
     * Test using a claim mapping function to extract the token principal name
     * @throws Exception
     */
    @Test
    public void testAltPrincipaNames() throws Exception {
        JsonObjectBuilder altBuilder = Json.createObjectBuilder()
                .add("upn", "upn:elytron@jboss.org");
        PlainObject plainObject = new PlainObject(new PlainHeader(), new Payload(createClaims(10, 0, altBuilder.build()).build().toString()));
        BearerTokenEvidence evidence = new BearerTokenEvidence(plainObject.serialize());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .claimToPrincipal((Attributes claims) -> {
                    // This is the MP-JWT spec logic
                    String pn = claims.getFirst("upn");
                    if (pn == null) {
                        pn = claims.getFirst("preferred_name");
                    }
                    if (pn == null) {
                        pn = claims.getFirst("sub");
                    }
                    return new NamePrincipal(pn);
                })
                .validator(JwtValidator.builder()
                                   .issuer("elytron-oauth2-realm")
                                   .audience("my-app-valid").build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(evidence);

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("upn:elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }
    /**
     * Test using a claim mapping function to extract the token principal name that returns null to validate
     * fallback to the {@linkplain TokenSecurityRealm.Builder#principalClaimName(String)} setting.
     * @throws Exception
     */
    @Test
    public void testAltPrincipaNamesSubFallback() throws Exception {
        PlainObject plainObject = new PlainObject(new PlainHeader(), new Payload(createClaims(10, 0).build().toString()));
        BearerTokenEvidence evidence = new BearerTokenEvidence(plainObject.serialize());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                                   .issuer("elytron-oauth2-realm")
                                   .audience("my-app-valid").build())
                .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(evidence);

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testTokenWithJkuValueAllowed() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + nonTlsServerPort, "https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        // token validation should succeed
        assertIdentityExist(securityRealm, evidence);
    }

    @Test
    public void testTokenWithJkuValueNotAllowed() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:50834")));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + nonTlsServerPort, "https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        // token validation should fail
        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testAllowedJkuValuesNotConfigured() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort)));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a,b) -> true).build())
                .build();

        // token validation should fail
        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testTokenWithoutJkuValue() throws Exception {
        BearerTokenEvidence evidence1 = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));
        BearerTokenEvidence evidence2 = new BearerTokenEvidence(
                createJwt(keyPair2, 60, -1, "2", null));

        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("1", keyPair1.getPublic());
        namedKeys.put("2", keyPair2.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + nonTlsServerPort, "https://localhost:" + serverPort)
                        .publicKeys(namedKeys)
                        .build())
                .build();

        // token validation should succeed
        assertIdentityExist(securityRealm, evidence1);
        assertIdentityExist(securityRealm, evidence2);
    }

    @Test
    public void testJkuFallbackResolvesKidWithoutJkuHeader() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);
    }

    @Test
    public void testJkuFallbackRejectedWhenNotInAllowedJkuValues() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + nonTlsServerPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testNamedKeysTakePrecedenceOverJkuFallback() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("1", keyPair3.getPublic());

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .publicKeys(namedKeys)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test
    public void testJkuFallbackUsedWhenKidMissingFromNamedKeys() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("2", keyPair2.getPublic());

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .publicKeys(namedKeys)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testSetJkuFallbackUrlRejectsInvalidUrl() {
        JwtValidator.builder().setJkuFallbackUrl("not a url :)");
    }

    @Test
    public void testJkuFallbackWithoutSslIsRejected() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testSetJkuFallbackUrlRejectsNonHttpsScheme() {
        JwtValidator.builder().setJkuFallbackUrl("http://localhost:" + nonTlsServerPort);
    }

    @Test
    public void testJkuFallbackWithEmptyKidDoesNotFetch() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "", null));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        int requestsBefore = server.getRequestCount();
        assertIdentityNotExist(securityRealm, evidence);
        assertEquals(requestsBefore, server.getRequestCount());
    }

    @Test
    public void testJkuFallbackEndpointFailureWithNoCachedKeys() throws Exception {
        Dispatcher alwaysFail = new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                return new MockResponse().setResponseCode(HttpsURLConnection.HTTP_NOT_FOUND);
            }
        };
        server.setDispatcher(alwaysFail);

        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testJkuFallbackRejectedWhenAllowedJkuValuesUnconfigured() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", null));

        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        // setAllowedJkuValues intentionally not called
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: happy path & config validation                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlResolvesKeyWhenKidAbsent() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlPrecedesDefaultPublicKeyWhenBothConfigured() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        ByteStringBuilder wrongKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(wrongKeyPem, keyPair3.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKey(wrongKeyPem.toArray())
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        // if the inline (wrong) default key were used instead of publicKeyUrl, this would fail
        assertIdentityExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }


    @Test(expected = IllegalArgumentException.class)
    public void testSetPublicKeyUrlRejectsNonHttpsScheme() {
        JwtValidator.builder().setPublicKeyUrl("http://localhost:" + nonTlsServerPort);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testSetPublicKeyUrlRejectsInvalidUrl() {
        JwtValidator.builder().setPublicKeyUrl("not a url :)");
    }

    @Test
    public void testPublicKeyUrlWithoutSslContextIsInert() throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: PEM edge cases                                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlMalformedPemFailsGracefully() throws Exception {
        server.setDispatcher(createTokenDispatcher(
                "-----BEGIN PUBLIC KEY-----\nnot-valid-base64-or-der!!!\n-----END PUBLIC KEY-----"));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        // must be a normal failed-auth result, never a RealmUnavailableException propagating out
        RealmIdentity identity = securityRealm.getRealmIdentity(evidence);
        assertNotNull(identity);
        assertFalse(identity.exists());

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlEmptyResponseFallsBackToDefaultKey() throws Exception {
        server.setDispatcher(createTokenDispatcher(""));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair1.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKey(publicKeyPem.toArray())
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlEmptyResponseNoFallbackFailsNormally() throws Exception {
        server.setDispatcher(createTokenDispatcher(""));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlWrongPemTypeTreatedAsUnusable() throws Exception {
        SelfSignedX509CertificateAndSigningKey selfSigned = SelfSignedX509CertificateAndSigningKey.builder()
                .setDn(new X500Principal("CN=wrong-pem-type-test"))
                .setKeyAlgorithmName("RSA")
                .setSignatureAlgorithmName("SHA256withRSA")
                .build();
        ByteStringBuilder certPem = new ByteStringBuilder();
        Pem.generatePemContent(certPem, "CERTIFICATE", ByteIterator.ofBytes(selfSigned.getSelfSignedCertificate().getEncoded()));

        server.setDispatcher(createTokenDispatcher(new String(certPem.toArray(), StandardCharsets.US_ASCII)));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: caching                                             //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlCachedAcrossRequests() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        int requestsBefore = server.getRequestCount();
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));
        assertEquals(requestsBefore + 1, server.getRequestCount());

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlRefetchesAfterTtlExpiry() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(0) // always expired: refetch on every lookup
                        .setJkuMinTimeBetweenRequests(0)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair2.getPublic())));
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair2, 60, -1)));
        assertIdentityNotExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: rate limiting / retry-storm fix                    //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlFetchFailureIsRateLimited() throws Exception {
        Dispatcher alwaysFail = new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                return new MockResponse().setResponseCode(HttpsURLConnection.HTTP_NOT_FOUND);
            }
        };
        server.setDispatcher(alwaysFail);

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(0) // always expired
                        .setJkuMinTimeBetweenRequests(60000) // long rate-limit window
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));

        int requestsBefore = server.getRequestCount();
        assertIdentityNotExist(securityRealm, evidence);
        int requestsAfterFirst = server.getRequestCount();
        assertEquals(requestsBefore + 1, requestsAfterFirst);

        // Regression test for the retry-storm bug: the original JwkManager-based cache only advanced
        // its rate-limit timestamp on a *successful* fetch, so once it started failing every request
        // re-attempted the fetch with no further throttling. Routing through JwksCache (which advances
        // the timestamp on both success and failure) must suppress these repeated attempts.
        assertIdentityNotExist(securityRealm, evidence);
        assertIdentityNotExist(securityRealm, evidence);
        assertEquals(requestsAfterFirst, server.getRequestCount());

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testPublicKeyUrlEndpointFailureWithNoCachedKey() throws Exception {
        Dispatcher alwaysFail = new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                return new MockResponse().setResponseCode(HttpsURLConnection.HTTP_NOT_FOUND);
            }
        };
        server.setDispatcher(alwaysFail);

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  retryOnVerificationFailure: generalized across all URL sources    //
    // ------------------------------------------------------------------ //

    @Test
    public void testRetryOnVerificationFailureDisabledByDefault() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L)
                        .setJkuMinTimeBetweenRequests(0)
                        // setRetryOnVerificationFailure intentionally not called (defaults to false)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair2.getPublic())));

        int requestsBefore = server.getRequestCount();
        assertIdentityNotExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair2, 60, -1)));
        assertEquals("retry disabled by default: no additional fetch should be attempted",
                requestsBefore, server.getRequestCount());

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testRetryOnVerificationFailureResolvesRotatedPublicKeyUrl() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L) // long TTL: a normal lookup would not refetch on its own
                        .setJkuMinTimeBetweenRequests(0)
                        .setRetryOnVerificationFailure(true)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        // warm the cache with keyPair1's key
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

        // rotate at the endpoint without waiting for TTL
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair2.getPublic())));

        // a token signed by the new key fails against the stale cache, but the forced-refresh retry recovers
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair2, 60, -1)));

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testRetryOnVerificationFailureResolvesRotatedJkuKey() throws Exception {
        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk1).toString()));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L)
                        .setJkuMinTimeBetweenRequests(0)
                        .setRetryOnVerificationFailure(true)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, new BearerTokenEvidence(
                createJwt(keyPair1, 60, -1, "1", new URI("https://localhost:" + serverPort))));

        // rotate: same kid "1" now maps to keyPair2 at the endpoint (kept stable on purpose, to isolate
        // the retry mechanism from the already-covered "unknown kid triggers refetch" behavior)
        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk2.setKid("1")).toString()));
        jwk2.setKid("2");

        assertIdentityExist(securityRealm, new BearerTokenEvidence(
                createJwt(keyPair2, 60, -1, "1", new URI("https://localhost:" + serverPort))));

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testRetryOnVerificationFailureResolvesRotatedJkuFallbackKey() throws Exception {
        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk1).toString()));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues("https://localhost:" + serverPort)
                        .setJkuFallbackUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L)
                        .setJkuMinTimeBetweenRequests(0)
                        .setRetryOnVerificationFailure(true)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", null)));

        server.setDispatcher(createTokenDispatcher(jwksToJson(jwk2.setKid("1")).toString()));
        jwk2.setKid("2");

        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair2, 60, -1, "1", null)));

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testRetryOnVerificationFailureStillRateLimited() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .setJkuTimeout(60000L)
                        .setJkuMinTimeBetweenRequests(500)
                        .setRetryOnVerificationFailure(true)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

        Thread.sleep(600); // clear the rate-limit window opened by the fetch above

        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair2.getPublic())));
        assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair2, 60, -1)));
        int requestsAfterFirstRetry = server.getRequestCount();

        // immediately after: still within the rate-limit window opened by that retry's fetch, so a
        // second forced-refresh attempt must be suppressed even though verification fails again
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair3.getPublic())));
        assertIdentityNotExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair3, 60, -1)));
        assertEquals("rate limiter must still suppress the forced retry",
                requestsAfterFirstRetry, server.getRequestCount());

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    @Test
    public void testRetryOnVerificationFailureNoOpWhenNoUrlBasedKeySource() throws Exception {
        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("1", keyPair2.getPublic()); // deliberately the wrong key for kid "1"

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "1", null));

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKeys(namedKeys)
                        .setRetryOnVerificationFailure(true)
                        .build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: allowedJkuValues independence                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlWorksWithoutAllowedJkuValuesConfigured() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        // setAllowedJkuValues intentionally not called
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        assertIdentityExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: bypass-guard fix                                    //
    // ------------------------------------------------------------------ //

    @Test
    public void testPublicKeyUrlAloneDoesNotTriggerSkipSignatureCheckBypass() throws Exception {
        server.setDispatcher(createTokenDispatcher(pemPublicKey(keyPair1.getPublic())));

        // signed with a DIFFERENT key than what publicKeyUrl serves
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair2, 60, -1));
        SSLContext sslContext = getSSLContext();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        // if the "nothing configured, skip verification" bypass wrongly fired here (because it didn't
        // account for publicKeyUrl), this would incorrectly succeed despite the signature mismatch
        assertIdentityNotExist(securityRealm, evidence);

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  publicKeyUrl: concurrency                                         //
    // ------------------------------------------------------------------ //

    @Test
    public void testConcurrentFirstFetchForPublicKeyUrl() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        CountDownLatch insideFetch = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        String pem = pemPublicKey(keyPair1.getPublic());

        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                fetchCount.incrementAndGet();
                insideFetch.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return new MockResponse().setBody(pem);
            }
        });

        SSLContext sslContext = getSSLContext();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setPublicKeyUrl("https://localhost:" + serverPort)
                        .useSslContext(sslContext)
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();

        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1));

        int threadCount = 4;
        Thread[] threads = new Thread[threadCount];
        boolean[] results = new boolean[threadCount];
        for (int i = 0; i < threadCount; i++) {
            final int idx = i;
            threads[i] = new Thread(() -> {
                try {
                    RealmIdentity identity = securityRealm.getRealmIdentity(evidence);
                    results[idx] = identity.exists();
                } catch (Exception e) {
                    results[idx] = false;
                }
            });
            threads[i].start();
        }

        assertTrue("Timed out waiting for fetch to start", insideFetch.await(5, TimeUnit.SECONDS));
        Thread.sleep(50);
        release.countDown();

        for (Thread t : threads) {
            t.join(5000);
        }

        assertEquals(1, fetchCount.get());
        for (boolean result : results) {
            assertTrue(result);
        }

        server.setDispatcher(createTokenDispatcher(jwksResponse));
    }

    // ------------------------------------------------------------------ //
    //  jku cache                                                         //
    // ------------------------------------------------------------------ //

    @Test
    public void testRsaAndEcKeysSharingKidInJwks() throws Exception {
        KeyPair ecKeyPair = p256KeyPair();
        JsonObject rsaEntry = jwksToJson(jwk1).getJsonArray("keys").getJsonObject(0);
        ControlledDispatcher dispatcher = new ControlledDispatcher(keys(rsaEntry, ecJwk("1", ecKeyPair)));
        server.setDispatcher(dispatcher);
        try {
            String jku = "https://localhost:" + serverPort + "/rsa-and-ec-same-kid";
            TokenSecurityRealm securityRealm = jkuRealm(jku, 60000L, 0);

            // bearer tokens keep using the RSA key although an EC key with the same kid follows it
            assertIdentityExist(securityRealm, jkuEvidence(keyPair1, "1", jku));
            // elliptic curve token evidence uses the EC key with that kid
            assertIdentityExist(securityRealm, new EllipticCurveTokenEvidence(createJwt(
                    new ECDSASigner(ecKeyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 60, -1, "1", new URI(jku))));
        } finally {
            server.setDispatcher(createTokenDispatcher(jwksResponse));
        }
    }

    @Test
    public void testRetryOnVerificationFailureOnlyForSignatureFailures() throws Exception {
        ControlledDispatcher dispatcher = new ControlledDispatcher(jwksToJson(jwk1).toString());
        server.setDispatcher(dispatcher);
        try {
            String jku = "https://localhost:" + serverPort + "/retry-claims";
            TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                    .principalClaimName("sub")
                    .validator(JwtValidator.builder()
                            .issuer("elytron-oauth2-realm")
                            .audience("my-app-valid")
                            .setAllowedJkuValues(jku)
                            .setJkuTimeout(60000L)
                            .setJkuMinTimeBetweenRequests(0)
                            .setRetryOnVerificationFailure(true)
                            .useSslContext(getSSLContext())
                            .useSslHostnameVerifier((a, b) -> true).build())
                    .build();

            assertIdentityExist(securityRealm, jkuEvidence(keyPair1, "1", jku));
            // correctly signed but expired: rejected for its claims, so no forced key refresh
            BearerTokenEvidence expired = new BearerTokenEvidence(createJwt(keyPair1, -60, -1, "1", new URI(jku)));
            for (int i = 0; i < 3; i++) {
                assertIdentityNotExist(securityRealm, expired);
            }
            assertEquals(1, dispatcher.requests.get());
        } finally {
            server.setDispatcher(createTokenDispatcher(jwksResponse));
        }
    }

    @Test
    public void testRetryOnVerificationFailureRecoversEcKeyRotationOfPublicKeyUrl() throws Exception {
        KeyPair ecKeyPair = p256KeyPair();
        ControlledDispatcher dispatcher = new ControlledDispatcher(pemPublicKey(keyPair1.getPublic()));
        server.setDispatcher(dispatcher);
        try {
            TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                    .principalClaimName("sub")
                    .validator(JwtValidator.builder()
                            .issuer("elytron-oauth2-realm")
                            .audience("my-app-valid")
                            .setPublicKeyUrl("https://localhost:" + serverPort + "/pem-rotation")
                            .setJkuTimeout(600000L)
                            .setJkuMinTimeBetweenRequests(0)
                            .setRetryOnVerificationFailure(true)
                            .useSslContext(getSSLContext())
                            .useSslHostnameVerifier((a, b) -> true).build())
                    .build();
            assertIdentityExist(securityRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1)));

            // the endpoint now serves an EC key: the cached RSA key cannot verify ES256, the forced refresh recovers
            dispatcher.body = pemPublicKey(ecKeyPair.getPublic());
            assertIdentityExist(securityRealm, new EllipticCurveTokenEvidence(createJwt(
                    new ECDSASigner(ecKeyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 60, -1, null, null)));
            assertEquals(2, dispatcher.requests.get());
        } finally {
            server.setDispatcher(createTokenDispatcher(jwksResponse));
        }
    }

    @Test
    public void testEmptyKidIsResolvedLikeAnyOtherKid() throws Exception {
        Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        namedKeys.put("", keyPair1.getPublic());
        TokenSecurityRealm namedKeysRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .publicKeys(namedKeys)
                        .build())
                .build();
        assertIdentityExist(namedKeysRealm, new BearerTokenEvidence(createJwt(keyPair1, 60, -1, "", null)));

        JsonObject emptyKidEntry = Json.createObjectBuilder(jwksToJson(jwk1).getJsonArray("keys").getJsonObject(0))
                .add("kid", "").build();
        server.setDispatcher(createTokenDispatcher(keys(emptyKidEntry)));
        try {
            String jku = "https://localhost:" + serverPort + "/empty-kid";
            assertIdentityExist(jkuRealm(jku, 60000L, 0), jkuEvidence(keyPair1, "", jku));
        } finally {
            server.setDispatcher(createTokenDispatcher(jwksResponse));
        }
    }

    private static KeyPair p256KeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static JsonObject ecJwk(String kid, KeyPair keyPair) {
        ECPublicKey publicKey = (ECPublicKey) keyPair.getPublic();
        return Json.createObjectBuilder().add("kty", "EC").add("kid", kid).add("use", "sig").add("crv", "P-256")
                .add("x", base64UrlCoordinate(publicKey.getW().getAffineX()))
                .add("y", base64UrlCoordinate(publicKey.getW().getAffineY()))
                .build();
    }

    private static String base64UrlCoordinate(BigInteger coordinate) {
        byte[] bytes = coordinate.toByteArray();
        byte[] fixed = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, fixed, 32 - length, length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(fixed);
    }

    private static String keys(JsonObject... entries) {
        JsonArrayBuilder array = Json.createArrayBuilder();
        for (JsonObject entry : entries) {
            array.add(entry);
        }
        return Json.createObjectBuilder().add("keys", array).build().toString();
    }

    private TokenSecurityRealm jkuRealm(String jku, long ttl, int minTimeBetweenRequests) throws Exception {
        return TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .setAllowedJkuValues(jku)
                        .setJkuTimeout(ttl)
                        .setJkuMinTimeBetweenRequests(minTimeBetweenRequests)
                        .useSslContext(getSSLContext())
                        .useSslHostnameVerifier((a, b) -> true).build())
                .build();
    }

    private static BearerTokenEvidence jkuEvidence(KeyPair keyPair, String kid, String jku) throws Exception {
        return new BearerTokenEvidence(createJwt(keyPair, 60, -1, kid, new URI(jku)));
    }

    /** Records the log records published to the logger it is added to (and its children). */
    /** Serves a configurable status and body and counts the requests it receives. */
    private static final class ControlledDispatcher extends Dispatcher {
        final AtomicInteger requests = new AtomicInteger();
        volatile int status = 200;
        volatile String body;

        ControlledDispatcher(String body) {
            this.body = body;
        }

        @Override
        public MockResponse dispatch(RecordedRequest recordedRequest) {
            requests.incrementAndGet();
            return new MockResponse().setResponseCode(status).setBody(body);
        }
    }

    private static String pemPublicKey(PublicKey publicKey) {
        ByteStringBuilder builder = new ByteStringBuilder();
        Pem.generatePemPublicKey(builder, publicKey);
        return new String(builder.toArray(), StandardCharsets.US_ASCII);
    }

    private void assertIdentityNotExist(SecurityRealm realm, Evidence evidence) throws RealmUnavailableException {
        RealmIdentity identity = realm.getRealmIdentity(evidence);
        assertNotNull(identity);
        assertFalse(identity.exists());
    }

    private void assertIdentityExist(SecurityRealm realm, Evidence evidence) throws RealmUnavailableException {
        RealmIdentity identity = realm.getRealmIdentity(evidence);
        assertNotNull(identity);
        assertTrue(identity.exists());
    }

    private X509TrustManager getTrustManager() throws Exception {
        KeyStore trustStore = KeyStore.getInstance("JKS");
        trustStore.load(new FileInputStream(trustStoreFile), PASSWORD);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        X509TrustManager tm = null;
        for (TrustManager tm1 : tmf.getTrustManagers()) {
            if (tm1 instanceof X509TrustManager) {
                tm = X509TrustManager.class.cast(tm1);
                break;
            }
        }
        assertNotNull(tm);
        return tm;
    }

    private SSLContext getSSLContext() throws Exception {
        X509TrustManager trustManager = getTrustManager();
        return new SSLContextBuilder()
                .setTrustManager(trustManager)
                .setClientMode(true)
                .setSessionTimeout(10)
                .build()
                .create();
    }

    private static Dispatcher createOneTimeDispatcher(String response) {
        return new Dispatcher() {
            boolean used = false;
            @Override
            public MockResponse dispatch(RecordedRequest recordedRequest) {
                if (!used) {
                    used = true;
                    return new MockResponse().setBody(response);
                } else {
                    return new MockResponse().setResponseCode(HttpsURLConnection.HTTP_NOT_FOUND);
                }
            }
        };
    }

    private void checkIdentityDoesNotExist(String kid, int port) throws Exception {
        BearerTokenEvidence evidence = new BearerTokenEvidence(createJwt(keyPair1, 60, -1, kid, new URI("https://localhost:" + port)));

        X509TrustManager tm = getTrustManager();
        SSLContext sslContext = new SSLContextBuilder().setTrustManager(tm).setClientMode(true).setSessionTimeout(10).build().create();

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder()
                        .issuer("elytron-oauth2-realm")
                        .audience("my-app-valid")
                        .useSslContext(sslContext).useSslHostnameVerifier((a,b) -> true).build())
                .build();

        assertIdentityNotExist(securityRealm, evidence);
    }
}
