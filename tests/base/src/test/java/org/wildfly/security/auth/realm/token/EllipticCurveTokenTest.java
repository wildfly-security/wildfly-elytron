/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.auth.realm.token;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.JWSAlgorithm;

import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createJwt;

import org.wildfly.common.bytes.ByteStringBuilder;
import org.wildfly.security.auth.SupportLevel;
import org.wildfly.security.evidence.EllipticCurveTokenEvidence;
import org.wildfly.security.auth.realm.token.validator.JwtValidator;
import org.wildfly.security.auth.realm.token.validator.OAuth2IntrospectValidator;
import org.wildfly.security.auth.server.RealmIdentity;
import org.wildfly.security.pem.Pem;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import org.junit.Test;

/**
 * Test Elliptical Curve signing code.
 */
public class EllipticCurveTokenTest {

    @Test
    public void testNimbusdsSignatureES256Test() throws Exception {
        // pin the curve: without initialize() the default EC curve depends on the JDK (P-256 on 17, P-384 on 21+)
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(
            new EllipticCurveTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256),
                JWSAlgorithm.ES256, 10, -1, null, null)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testNimbusdsSignatureES384Test() throws Exception {
        // pin the curve: without initialize() the default EC curve depends on the JDK (P-256 on 17, P-384 on 21+)
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(
            new EllipticCurveTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_384),
                JWSAlgorithm.ES384, 10, -1, null, null)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testNimbusdsSignatureES521Test() throws Exception {
        // Pin the curve explicitly: KeyPairGenerator.getInstance("EC") without initialize()
        // defaults to P-384 on this JVM, not P-521 - previously masking the DER
        // length-encoding bug in JwtValidator.encodeDER() for ES512.
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp521r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(
            new EllipticCurveTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_521),
                JWSAlgorithm.ES512, 10, -1, null, null)));

        assertNotNull(realmIdentity);
        assertTrue(realmIdentity.exists());
        assertEquals("elytron@jboss.org", realmIdentity.getRealmIdentityPrincipal().getName());
    }

    @Test
    public void testTamperedSignatureFailsCleanly() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        String jwt = createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 10, -1, null, null);
        String[] parts = jwt.split("\\.", -1);
        byte[] signatureBytes = Base64.getUrlDecoder().decode(parts[2]);
        signatureBytes[0] ^= 0x01; // flip a single bit in R
        String tamperedSignature = Base64.getUrlEncoder().withoutPadding().encodeToString(signatureBytes);
        String tamperedJwt = parts[0] + "." + parts[1] + "." + tamperedSignature;

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(tamperedJwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testOddLengthP1363SignatureFailsCleanly() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        String jwt = createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 10, -1, null, null);
        String[] parts = jwt.split("\\.", -1);
        byte[] signatureBytes = Base64.getUrlDecoder().decode(parts[2]);
        // drop one byte so convertP1363ToDER's "length % 2 != 0" guard is hit
        byte[] oddLengthSignature = Arrays.copyOf(signatureBytes, signatureBytes.length - 1);
        String malformedJwt = parts[0] + "." + parts[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(oddLengthSignature);

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(malformedJwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testWrongEvenLengthP1363SignatureFailsCleanly() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        String jwt = createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 10, -1, null, null);
        String[] parts = jwt.split("\\.", -1);
        // even length, but far too short to be a genuine P-256 (64-byte) P1363 signature
        byte[] tooShortSignature = new byte[] { 0x01, 0x02, 0x03, 0x04 };
        String malformedJwt = parts[0] + "." + parts[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(tooShortSignature);

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(malformedJwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testAlgHeaderAgainstMismatchedCurveKeyFailsCleanly() throws Exception {
        KeyPairGenerator p256Generator = KeyPairGenerator.getInstance("EC");
        p256Generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair signingKeyPair = p256Generator.generateKeyPair(); // genuinely signs the token: P-256/ES256

        KeyPairGenerator p384Generator = KeyPairGenerator.getInstance("EC");
        p384Generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair configuredKeyPair = p384Generator.generateKeyPair(); // realm is configured with an unrelated P-384 key

        String jwt = createJwt(new ECDSASigner(signingKeyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 10, -1, null, null);

        ByteStringBuilder mismatchedPublicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(mismatchedPublicKeyPem, configuredKeyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(mismatchedPublicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(jwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testEllipticCurveEvidenceThroughOAuth2IntrospectValidatorFailsCleanly() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        String jwt = createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256), JWSAlgorithm.ES256, 10, -1, null, null);

        // OAuth2IntrospectValidator has no EC verification logic at all.
        // Must fail cleanly without any network call.
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(OAuth2IntrospectValidator.builder()
                .tokenIntrospectionUrl(new URL("http://localhost/unreachable-introspect"))
                .clientId("test-client")
                .clientSecret("test-secret")
                .build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(jwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testGetEvidenceVerifySupportVariesByConfiguredValidator() throws Exception {
        TokenSecurityRealm jwtBackedRealm = TokenSecurityRealm.builder()
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .build())
            .build();
        assertEquals(SupportLevel.POSSIBLY_SUPPORTED,
            jwtBackedRealm.getEvidenceVerifySupport(EllipticCurveTokenEvidence.class, null));

        TokenSecurityRealm oauth2BackedRealm = TokenSecurityRealm.builder()
            .validator(OAuth2IntrospectValidator.builder()
                .tokenIntrospectionUrl(new URL("http://localhost/unreachable-introspect"))
                .clientId("test-client")
                .clientSecret("test-secret")
                .build())
            .build();
        assertEquals(SupportLevel.UNSUPPORTED,
            oauth2BackedRealm.getEvidenceVerifySupport(EllipticCurveTokenEvidence.class, null));
    }

    @Test
    public void testPaddedSignatureIsRejected() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
                .principalClaimName("sub")
                .validator(JwtValidator.builder().publicKey(keyPair.getPublic()).build())
                .build();

        String es256 = signedJwt("ES256", "SHA256withECDSAinP1363Format", keyPair);
        assertTrue(securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(es256)).exists());

        // the same signature with zero padding in front of R and S is longer than the P-256 signature size
        String[] parts = es256.split("[.]");
        byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
        byte[] padded = new byte[signature.length + 2];
        System.arraycopy(signature, 0, padded, 1, 32);
        System.arraycopy(signature, 32, padded, 34, 32);
        String paddedJwt = parts[0] + "." + parts[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(padded);
        assertFalse(securityRealm.getRealmIdentity(new EllipticCurveTokenEvidence(paddedJwt)).exists());
    }

    private static String signedJwt(String alg, String jcaAlgorithm, KeyPair keyPair) throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        long now = System.currentTimeMillis() / 1000;
        String signingInput = encoder.encodeToString(("{\"alg\":\"" + alg + "\"}").getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(("{\"sub\":\"elytron@jboss.org\",\"exp\":" + (now + 60) + "}").getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance(jcaAlgorithm);
        signer.initSign(keyPair.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
        return signingInput + "." + encoder.encodeToString(signer.sign());
    }
}
