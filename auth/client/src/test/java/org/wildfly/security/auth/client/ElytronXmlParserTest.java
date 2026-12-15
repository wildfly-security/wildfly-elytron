/*
 * JBoss, Home of Professional Open Source.
 * Copyright 2019 Red Hat, Inc., and individual contributors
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
package org.wildfly.security.auth.client;

import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.security.auth.x500.X500Principal;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.wildfly.client.config.ConfigXMLParseException;
import org.wildfly.security.SecurityFactory;
import org.wildfly.security.credential.PasswordCredential;
import org.wildfly.security.password.Password;
import org.wildfly.security.password.interfaces.ClearPassword;
import org.wildfly.security.ssl.X509RevocationTrustManager;
import org.wildfly.security.x500.cert.SelfSignedX509CertificateAndSigningKey;
import org.wildfly.security.x500.cert.X509CertificateBuilder;

/**
 * @author Tomas Hofman (thofman@redhat.com)
 */
public class ElytronXmlParserTest {

    private static File KEYSTORE_DIR = new File("./target/keystore");
    private static final String CLIENT_KEYSTORE_FILENAME = "/client.keystore";
    private static final char[] PASSWORD = "password".toCharArray();


    /**
     * ELY-1428
     */
    private static void createClientKeyStore(KeyStore clientKeyStore) throws Exception {
        // Generate testclient2.example.com self signed certificate
        X500Principal testClient2DN = new X500Principal("CN=testclient2.example.com, OU=JBoss, O=Red Hat, L=Raleigh, ST=North Carolina, C=US");
        SelfSignedX509CertificateAndSigningKey testClient2SelfSignedX509CertificateAndSigningKey = SelfSignedX509CertificateAndSigningKey.builder()
                .setKeyAlgorithmName("DSA")
                .setSignatureAlgorithmName("SHA1withDSA")
                .setDn(testClient2DN)
                .setKeySize(1024)
                .build();
        X509Certificate testClient2Certificate = testClient2SelfSignedX509CertificateAndSigningKey.getSelfSignedCertificate();
        clientKeyStore.setKeyEntry("dnsincnclient", testClient2SelfSignedX509CertificateAndSigningKey.getSigningKey(), PASSWORD, new X509Certificate[]{testClient2Certificate});


        // Generate Test Authority self signed certificate
        X500Principal testAuthorityDN = new X500Principal("CN=Test Authority, OU=JBoss, O=Red Hat, L=Raleigh, ST=North Carolina, C=US");
        SelfSignedX509CertificateAndSigningKey testAuthoritySelfSignedX509CertificateAndSigningKey = SelfSignedX509CertificateAndSigningKey.builder()
                .setDn(testAuthorityDN)
                .setKeyAlgorithmName("RSA")
                .setSignatureAlgorithmName("SHA1withRSA")
                .build();
        X509Certificate testAuthorityCertificate = testAuthoritySelfSignedX509CertificateAndSigningKey.getSelfSignedCertificate();
        clientKeyStore.setKeyEntry("testauthority", testAuthoritySelfSignedX509CertificateAndSigningKey.getSigningKey(), PASSWORD, new X509Certificate[]{testAuthorityCertificate});


        // Generate Test Client 1 self signed certificate
        X500Principal testClient1DN = new X500Principal("CN=Test Client 1, OU=JBoss, O=Red Hat, L=Raleigh, ST=North Carolina, C=US");
        SelfSignedX509CertificateAndSigningKey testClient1SelfSignedX509CertificateAndSigningKey = SelfSignedX509CertificateAndSigningKey.builder()
                .setDn(testClient1DN)
                .setKeyAlgorithmName("RSA")
                .setSignatureAlgorithmName("SHA1withRSA")
                .addExtension(false, "SubjectAlternativeName", "DNS:testclient1.example.com")
                .build();
        X509Certificate testClient1Certificate = testClient1SelfSignedX509CertificateAndSigningKey.getSelfSignedCertificate();
        clientKeyStore.setKeyEntry("testclient1", testClient1SelfSignedX509CertificateAndSigningKey.getSigningKey(), PASSWORD, new X509Certificate[]{testClient1Certificate});


        // Generate Signed Test Client certificate signed by Test Authority
        X500Principal signedTestClientDN = new X500Principal("CN=Signed Test Client, OU=JBoss, O=Red Hat, ST=North Carolina, C=US");

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        KeyPair signedTestClientGeneratedKeys = keyPairGenerator.generateKeyPair();
        PrivateKey signedTestClientSigningKey = signedTestClientGeneratedKeys.getPrivate();
        PublicKey signedTestClientPublicKey = signedTestClientGeneratedKeys.getPublic();

        X509Certificate signedTestClientCertificate = new X509CertificateBuilder()
                .setIssuerDn(testAuthorityDN)
                .setSubjectDn(signedTestClientDN)
                .setSignatureAlgorithmName("SHA1withRSA")
                .setSigningKey(testAuthoritySelfSignedX509CertificateAndSigningKey.getSigningKey())
                .setPublicKey(signedTestClientPublicKey)
                .build();
        clientKeyStore.setKeyEntry("testclientsignedbyca", signedTestClientSigningKey, PASSWORD, new X509Certificate[]{signedTestClientCertificate, testAuthorityCertificate});

        // Trusted certificate entry so the keystore can also serve as a trust-store with a trust anchor
        // (required to build a revocation/OCSP-stapling trust manager, see checkSSLContextWithOCSPStapling).
        clientKeyStore.setCertificateEntry("ca", testAuthorityCertificate);
    }

    @Test
    public void testKeyStoreClearPassword() throws ConfigXMLParseException, URISyntaxException {
        assertAuthContext("test-wildfly-config-v1_4.xml");
    }

    @Test
    public void testKeyStoreMaskedPassword() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_4.xml");
        RuleNode<SecurityFactory<SSLContext>> node = authContext.create().sslRuleMatching(new URI("http://masked/"), null, null);
        Assert.assertNotNull(node);
        Assert.assertNotNull(node.getConfiguration().create());
    }

    @Test
    public void testKeyStoreEmptyType() throws ConfigXMLParseException, URISyntaxException {
        assertAuthContext("test-wildfly-config-v1_4.xml");
    }

    @Test
    public void testClearCredential() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_4.xml");
        RuleNode<AuthenticationConfiguration> node = getNode(authContext, "http://clear/");
        Password password = node.getConfiguration().getCredentialSource().getCredential(PasswordCredential.class).getPassword();
        Assert.assertTrue(password instanceof ClearPassword);
        Assert.assertEquals(new String(PASSWORD), new String(((ClearPassword)password).getPassword()));
    }

    @Test
    public void testMaskedCredential() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_4.xml");
        RuleNode<AuthenticationConfiguration> node = getNode(authContext, "http://masked/");
        Password password = node.getConfiguration().getCredentialSource().getCredential(PasswordCredential.class).getPassword();
        Assert.assertEquals(new String(PASSWORD), new String(((ClearPassword)password).getPassword()));
    }


    @Test
    public void testWebservices() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_5.xml");
        RuleNode<AuthenticationConfiguration> node = getNode(authContext, "http://webservices/");
        String wsHttpMechanism  = node.getConfiguration().getWsHttpMechanism();
        String wsSecurityType = node.getConfiguration().getWsSecurityType();
        Assert.assertEquals("BASIC", wsHttpMechanism);
        Assert.assertEquals("UsernameToken", wsSecurityType);
    }

    @Test
    public void testEmptyWebServices() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_5.xml");
        RuleNode<AuthenticationConfiguration> node = getNode(authContext, "http://webservices-empty/");
        String wsSecurityType = node.getConfiguration().getWsSecurityType();
        String wsHttpMechanism  = node.getConfiguration().getWsHttpMechanism();
        Assert.assertNull(wsHttpMechanism);
        Assert.assertNull(wsSecurityType);
    }

    @Test
    public void testCipherSuites() throws Exception {
        SecurityFactory<AuthenticationContext> authContext = assertAuthContext("test-wildfly-config-v1_5.xml");
        checkSSLContext(authContext, "http://both.org");
        checkSSLContext(authContext, "http://selector-only.org");
        checkSSLContext(authContext, "http://names-only.org");
    }

    // stability:preview begin
    @Test
    public void testCheckSSLContextWithOCSPStapling() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8.xml");
        SecurityFactory<AuthenticationContext> authContext = ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
        Assert.assertNotNull(authContext);
        Assert.assertNotNull(authContext.create().getSslRules());

        // Actually build the SSL contexts so the accept-ocsp-stapling trust-manager path is exercised
        // (a non-null getSslRules() alone never invokes the SSLContext supplier).

        // accept-ocsp-stapling without a responder certificate - the default use case.
        checkSSLContext(authContext, "http://stapling-no-responder");

        // accept-ocsp-stapling with an explicit responder certificate.
        checkSSLContext(authContext, "http://stapling-responder");
    }

    /**
     * ELY-434: accept-ocsp-stapling combined with a bare &lt;ocsp/&gt; (no competing soft-fail,
     * responder-certificate or responder-keystore of its own) must parse and build.
     */
    @Test
    public void testCheckSSLContextWithOCSPStaplingCombinedWithOcsp() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8.xml");
        SecurityFactory<AuthenticationContext> authContext = ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
        checkSSLContext(authContext, "http://stapling-with-ocsp");
    }

    /**
     * ELY-434: accept-ocsp-stapling combined with &lt;ocsp&gt; must be rejected at parse time if
     * the stapling element also carries its own soft-fail, responder-certificate or
     * responder-keystore.
     */
    @Test
    public void testStaplingConflictingWithOcspIsRejected() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8-stapling-conflicts-with-ocsp.xml");
        try {
            ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
            Assert.fail("Expected ConfigXMLParseException for accept-ocsp-stapling conflicting with ocsp");
        } catch (ConfigXMLParseException expected) {
            Assert.assertTrue("Expected ELY14011 in: " + expected.getMessage(), expected.getMessage().contains("ELY14011"));
        }
    }

    /**
     * ELY-434: an accept-ocsp-stapling context without a trust-store must be rejected.
     */
    @Test
    public void testStaplingWithoutTrustStoreIsRejected() throws Exception {
        assertStaplingRejectedWithoutTrustStore("test-wildfly-config-v1_8-stapling-no-trust.xml");
    }

    /**
     * ELY-434: a trust-manager without a trust-store is not enough for accept-ocsp-stapling. It must be
     * rejected at parse time with ELY14009 and an XML location, not with an IllegalArgumentException
     * from the trust manager builder.
     */
    @Test
    public void testStaplingWithTrustManagerButNoTrustStoreIsRejected() throws Exception {
        assertStaplingRejectedWithoutTrustStore("test-wildfly-config-v1_8-stapling-trust-manager-no-trust-store.xml");
    }

    private void assertStaplingRejectedWithoutTrustStore(String resource) throws Exception {
        URL config = getClass().getResource(resource);
        try {
            ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
            Assert.fail("Expected ConfigXMLParseException for accept-ocsp-stapling without a trust-store");
        } catch (ConfigXMLParseException expected) {
            Assert.assertTrue("Expected ELY14009 in: " + expected.getMessage(), expected.getMessage().contains("ELY14009"));
            Assert.assertTrue("Expected a trust-store only message: " + expected.getMessage(), expected.getMessage().contains("requires a \"trust-store\" to be configured"));
            Assert.assertNotNull("Expected an XML location", expected.getLocation());
            Assert.assertTrue("Expected a line number in the location: " + expected.getLocation(), expected.getLocation().getLineNumber() > 0);
        }
    }

    /**
     * ELY-434: a responder-keystore specified without a responder-certificate must be rejected.
     */
    @Test
    public void testStaplingResponderKeystoreWithoutCertificateIsRejected() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8-stapling-responder-keystore-no-cert.xml");
        try {
            ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
            Assert.fail("Expected ConfigXMLParseException for responder-keystore without responder-certificate");
        } catch (ConfigXMLParseException expected) {
            Assert.assertTrue("Expected ELY14010 in: " + expected.getMessage(), expected.getMessage().contains("ELY14010"));
        }
    }

    /**
     * ELY-434: a responder-keystore that names an undefined key-store must be rejected.
     */
    @Test
    public void testStaplingUnknownResponderKeystoreIsRejected() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8-stapling-unknown-responder-keystore.xml");
        try {
            ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
            Assert.fail("Expected ConfigXMLParseException for an unknown responder-keystore");
        } catch (ConfigXMLParseException expected) {
            Assert.assertTrue("Expected ELY02010 in: " + expected.getMessage(), expected.getMessage().contains("ELY02010"));
        }
    }

    /**
     * ELY-434: a responder-certificate alias that is not present in the responder key-store must be
     * rejected.
     */
    @Test
    public void testStaplingUnknownResponderCertificateIsRejected() throws Exception {
        URL config = getClass().getResource("test-wildfly-config-v1_8-stapling-unknown-responder-cert.xml");
        // The missing alias is detected when the trust manager is built (during parse, since the SSL
        // contexts are built eagerly), so cover both the parse and the create paths.
        try {
            SecurityFactory<AuthenticationContext> authContext = ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
            checkSSLContext(authContext, "http://stapling-unknown-responder-cert");
            Assert.fail("Expected ConfigXMLParseException for an unknown responder-certificate alias");
        } catch (ConfigXMLParseException expected) {
            Assert.assertTrue("Expected ELY01159 in: " + expected.getMessage(), expected.getMessage().contains("ELY01159"));
        }
    }
    // stability:preview end

    /**
     * DEFAULT-stability assertion: {@code setAcceptOCSPStapling} must not exist on the builder.
     * Skipped on the normal (non-DEFAULT) build where the method is present.
     */
    @Test
    public void testSetAcceptOCSPStaplingAbsentAtDefault() throws Exception {
        boolean methodPresent;
        try {
            Method m = X509RevocationTrustManager.Builder.class.getMethod("setAcceptOCSPStapling", boolean.class);
            methodPresent = (m != null);
        } catch (NoSuchMethodException e) {
            methodPresent = false;
        }
        Assume.assumeFalse("setAcceptOCSPStapling is present; skipping DEFAULT-only assertion", methodPresent);
        // If we reach here we are in the DEFAULT build: the method must be absent.
        try {
            X509RevocationTrustManager.Builder.class.getMethod("setAcceptOCSPStapling", boolean.class);
            Assert.fail("setAcceptOCSPStapling must not be present in the DEFAULT build");
        } catch (NoSuchMethodException expected) {
            // correct
        }
    }

    /**
     * DEFAULT-stability assertion: the preview namespace {@code urn:elytron:client:preview:1.8} must
     * be absent from {@code KNOWN_NAMESPACES} when {@code VERSION_1_8_PREVIEW} has been stripped.
     * Skipped on the normal (non-DEFAULT) build where the namespace is known.
     */
    @Test
    public void testPreviewNamespaceUnknownAtDefault() throws Exception {
        boolean methodPresent;
        try {
            Method m = X509RevocationTrustManager.Builder.class.getMethod("setAcceptOCSPStapling", boolean.class);
            methodPresent = (m != null);
        } catch (NoSuchMethodException e) {
            methodPresent = false;
        }
        Assume.assumeFalse("setAcceptOCSPStapling is present; not in DEFAULT build, skipping", methodPresent);
        Assert.assertFalse(
                "Preview namespace urn:elytron:client:preview:1.8 must not be in KNOWN_NAMESPACES at DEFAULT",
                ElytronXmlParser.KNOWN_NAMESPACES.containsKey("urn:elytron:client:preview:1.8"));
    }

    private void checkSSLContext(SecurityFactory<AuthenticationContext> authContext, String uri) throws Exception {
        RuleNode<SecurityFactory<SSLContext>> node = authContext.create().sslRuleMatching(new URI(uri), null, null);
        Assert.assertNotNull(node);
        Assert.assertNotNull(node.getConfiguration().create());
    }

    private SecurityFactory<AuthenticationContext> assertAuthContext(final String resource) throws ConfigXMLParseException, URISyntaxException {
        URL config = getClass().getResource(resource);
        SecurityFactory<AuthenticationContext> authContext = ElytronXmlParser.parseAuthenticationClientConfiguration(config.toURI());
        Assert.assertNotNull(authContext);
        return authContext;
    }

    private RuleNode<AuthenticationConfiguration> getNode(SecurityFactory<AuthenticationContext> authContext, String uri)
            throws GeneralSecurityException, URISyntaxException {
        RuleNode<AuthenticationConfiguration> node = authContext.create().authRuleMatching(new URI(uri), null, null);
        Assert.assertNotNull(node);
        return node;
    }

    @BeforeClass
    public static void prepareKeyStores() throws Exception {
        if (KEYSTORE_DIR.exists() == false) {
            KEYSTORE_DIR.mkdirs();
        }

        KeyStore clientKeyStore = KeyStore.getInstance("JKS");
        clientKeyStore.load(null, null);

        createClientKeyStore(clientKeyStore);

        File clientFile = new File(KEYSTORE_DIR, CLIENT_KEYSTORE_FILENAME);

        try (FileOutputStream clientStream = new FileOutputStream(clientFile)){
            clientKeyStore.store(clientStream, PASSWORD);
        }
    }

    @AfterClass
    public static void removeProvider() {
        Assert.assertTrue("Keystore deleted", new File(KEYSTORE_DIR, CLIENT_KEYSTORE_FILENAME).delete());
        Assert.assertTrue("Keystore directory deleted", KEYSTORE_DIR.delete());
    }
}
