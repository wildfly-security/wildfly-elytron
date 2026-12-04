/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.auth.realm.token;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.impl.ECDSA;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.JWSAlgorithm;

import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createJwt;
import static org.wildfly.security.realm.token.test.util.JwtTestUtil.createClaims;

import org.wildfly.common.bytes.ByteStringBuilder;
import org.wildfly.security.evidence.BearerTokenEvidence;
import org.wildfly.security.auth.realm.token.validator.JwtValidator;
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
            new BearerTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_256),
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
            new BearerTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_384),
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
            new BearerTokenEvidence(createJwt(new ECDSASigner(keyPair.getPrivate(), Curve.P_521),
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

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(tamperedJwt));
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

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(malformedJwt));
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

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(malformedJwt));
        assertFalse(realmIdentity.exists());
    }

    @Test
    public void testAlgHeaderAgainstMismatchedCurveKeyFailsCleanly() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp521r1"));
        KeyPair keyPair = generator.generateKeyPair();

        String encodedHeader = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("{\"alg\":\"ES256\",\"typ\":\"jwt\"}".getBytes(StandardCharsets.UTF_8));
        String encodedClaims = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(createClaims(60, -1).build().toString().getBytes(StandardCharsets.UTF_8));
        String signingInput = encodedHeader + "." + encodedClaims;

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
        // JWS requires the fixed-length P1363 (R||S) form; P-521 => 2 * 66 = 132 bytes
        byte[] p1363Signature = ECDSA.transcodeSignatureToConcat(signer.sign(), 132);
        String jwt = signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(p1363Signature);

        ByteStringBuilder publicKeyPem = new ByteStringBuilder();
        Pem.generatePemPublicKey(publicKeyPem, keyPair.getPublic());

        TokenSecurityRealm securityRealm = TokenSecurityRealm.builder()
            .principalClaimName("sub")
            .validator(JwtValidator.builder()
                .issuer("elytron-oauth2-realm")
                .audience("my-app-valid")
                .publicKey(publicKeyPem.toArray()).build())
            .build();

        RealmIdentity realmIdentity = securityRealm.getRealmIdentity(new BearerTokenEvidence(jwt));
        assertFalse(realmIdentity.exists());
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
        assertTrue(securityRealm.getRealmIdentity(new BearerTokenEvidence(es256)).exists());

        // the same signature with zero padding in front of R and S is longer than the P-256 signature size
        String[] parts = es256.split("[.]");
        byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
        byte[] padded = new byte[signature.length + 2];
        System.arraycopy(signature, 0, padded, 1, 32);
        System.arraycopy(signature, 32, padded, 34, 32);
        String paddedJwt = parts[0] + "." + parts[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(padded);
        assertFalse(securityRealm.getRealmIdentity(new BearerTokenEvidence(paddedJwt)).exists());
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
