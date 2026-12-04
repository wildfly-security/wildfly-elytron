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

package org.wildfly.security.auth.realm.token.validator;

import static java.util.Arrays.asList;
import static org.wildfly.common.Assert.checkNotNullParam;
import static org.wildfly.security.auth.realm.token._private.ElytronMessages.log;
import static org.wildfly.security.json.util.JsonUtil.toAttributes;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import org.wildfly.common.iteration.ByteIterator;
import org.wildfly.common.iteration.CodePointIterator;
import org.wildfly.security.auth.realm.token.TokenValidator;
import org.wildfly.security.auth.server.RealmUnavailableException;
import org.wildfly.security.authz.Attributes;
import org.wildfly.security.evidence.BearerTokenEvidence;
import org.wildfly.security.evidence.CommonTokenEvidence;
import org.wildfly.security.evidence.Evidence;
import org.wildfly.security.pem.Pem;
import org.wildfly.security.pem.PemEntry;

/**
 * <p>A {@link TokenValidator} capable of validating and parsing JWT. Most of the validations performed by this validator are
 * based on RFC-7523 (JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants).
 *
 * <p>This validator can also be used as a JWT parser only. In this case, for security reasons, you need to make sure that
 * JWT validations such as issuer, audience and signature checks are performed before obtaining identities from this realm.
 *
 * @author <a href="mailto:psilva@redhat.com">Pedro Igor</a>
 */
public class JwtValidator implements TokenValidator {

    /**
     * Returns a {@link Builder} instance that can be used to configure and create a {@link JwtValidator}.
     *
     * @return a {@link Builder} instance
     */
    public static Builder builder() {
        return new Builder();
    }

    private final Set<String> issuers;
    private final Set<String> audiences;
    private final TokenKeyManager keyManager;
    private final boolean retryOnVerificationFailure;

    JwtValidator(Builder configuration) {
        this.issuers = checkNotNullParam("issuers", configuration.issuers);
        this.audiences = checkNotNullParam("audience", configuration.audience);
        Set<String> allowedJkuValues = checkNotNullParam("allowedJkuValues", configuration.allowedJkuValues);
        this.retryOnVerificationFailure = configuration.retryOnVerificationFailure;
        this.keyManager = new TokenKeyManager(configuration.sslContext, configuration.hostnameVerifier,
                configuration.updateTimeout, configuration.connectionTimeout, configuration.readTimeout,
                configuration.minTimeBetweenRequests, allowedJkuValues, configuration.namedKeys,
                configuration.publicKey, configuration.jkuFallbackUrl, configuration.publicKeyUrl);

        if (!keyManager.hasAnyKeySource()) {
            log.tokenRealmJwtWarnNoPublicKeyIgnoringSignatureCheck();
        }

        if (issuers.isEmpty()) {
            log.tokenRealmJwtWarnNoIssuerIgnoringIssuerCheck();
        }
        if (audiences.isEmpty()) {
            log.tokenRealmJwtWarnNoAudienceIgnoringAudienceCheck();
        }
        if (allowedJkuValues.isEmpty()) {
            log.allowedJkuValuesNotConfigured();
        }
    }

    @Override
    public Attributes validate(BearerTokenEvidence evidence) throws RealmUnavailableException {
        return validate((Evidence) evidence);
    }

    /**
     * Process an RSA or EC (Ellipitic Curve) based JWT token.
     * @param evidence
     * @return claims as Attributes
     * @throws RealmUnavailableException
     */
    public Attributes validate(Evidence evidence) throws RealmUnavailableException {
        checkNotNullParam("evidence", evidence);
        if (!(evidence instanceof CommonTokenEvidence)) {
            return null;
        }
        CommonTokenEvidence tokenEvidence = (CommonTokenEvidence) evidence;
        String jwt = tokenEvidence.getToken();

        String[] parts = jwt.split("\\.", -1);

        if (parts.length < 3) {
            throw log.tokenRealmJwtInvalidFormat();
        }

        JsonObject claims = extractClaims(parts[1]);

        boolean validSignature = verifySignature(parts, tokenEvidence, false);

        // After a failed signature verification, optionally attempt one forced-refresh retry against whichever
        // URL-backed key source was in play (subject to that source's own rate limiter, so this cannot
        // be used to flood the key endpoint). Tokens rejected for their claims never trigger a refresh.
        if (!validSignature && retryOnVerificationFailure) {
            log.retryingVerificationWithForcedKeyRefresh();
            validSignature = verifySignature(parts, tokenEvidence, true);
        }

        if (validSignature
                && hasValidIssuer(claims)
                && hasValidAudience(claims)
                && verifyTimeConstraints(claims)) {
            return toAttributes(claims);
        }

        return null;
    }

    private boolean verifyTimeConstraints(JsonObject claims) {
        long currentTime = currentTimeInSeconds();
        if (claims.containsKey("exp")) {
            boolean expired = currentTime > claims.getJsonNumber("exp").longValue();

            if (expired) {
                log.debug("Token expired");
                return false;
            }
        }
        if (claims.containsKey("nbf")) {
            boolean notBefore = currentTime >= claims.getJsonNumber("nbf").longValue();

            if (!notBefore) {
                log.debugf("Token is before [%s]", notBefore);
                return false;
            }
        }

        return true;
    }

    private JsonObject extractClaims(String encodedClaims) throws RealmUnavailableException {
        JsonObject retValue = null;
        JsonReader jsonReader = null;
        try {
            Base64.Decoder urlDecoder = Base64.getUrlDecoder();
            CodePointIterator decodedClaims = CodePointIterator.ofUtf8Bytes(urlDecoder.decode(encodedClaims));
            jsonReader = Json.createReader(decodedClaims.asUtf8().asInputStream());
            retValue = jsonReader.readObject();
        } catch (Exception cause) {
            throw log.tokenRealmJwtParseFailed(cause);
        } finally {
            if (jsonReader != null) {
                jsonReader.close();
            }
        }
        return retValue;
    }

    private boolean verifySignature(String[] parts, CommonTokenEvidence evidence, boolean forceKeyRefresh) throws RealmUnavailableException {
        if (!keyManager.hasAnyKeySource()) {
            return true;
        }

        if (isEllipticCurveToken(parts[0])) {
            return verifyECDSASignature(parts, evidence, forceKeyRefresh);
        }

        String encodedHeader = parts[0];
        String encodedClaims = parts[1];
        String encodedSignature = parts[2];

        try {
            byte[] decodedSignature = Base64.getUrlDecoder().decode(encodedSignature);

            Signature signature = createSignature(encodedHeader, encodedClaims, evidence, forceKeyRefresh);
            boolean verify = signature != null ? ByteIterator.ofBytes(decodedSignature).verify(signature) : false;

            if (!verify) {
                log.debug("Signature verification failed");
            }

            return verify;
        } catch (Exception cause) {
            throw log.tokenRealmJwtSignatureCheckFailed(cause);
        }
    }

    /**
     * Determines from the token header whether this is an Elliptic Curve (ES*) token, which needs the
     * ECDSA (P1363 to DER) verification path rather than the RSA path. Returns {@code false} when the
     * header cannot be read; the RSA path then surfaces the malformed token through its own handling.
     */
    private static boolean isEllipticCurveToken(String encodedHeader) {
        try {
            byte[] headerDecoded = Base64.getUrlDecoder().decode(encodedHeader);
            try (JsonReader jsonReader = Json.createReader(ByteIterator.ofBytes(headerDecoded).asInputStream())) {
                JsonString alg = (JsonString) jsonReader.readObject().get("alg");
                return alg != null && alg.getString().startsWith("ES");
            }
        } catch (RuntimeException e) {
            return false;
        }
    }

    private boolean verifyECDSASignature(String[] parts, CommonTokenEvidence evidence, boolean forceKeyRefresh) {
        // The data that was signed is "header.payload" (using Base64URL encoding)
        String signedData = parts[0] + "." + parts[1];
        byte[] signedDataBytes = signedData.getBytes();


        // IMPORTANT: Convert JWS P1363 signature format to DER format
        // java.security.Signature "SHA256withECDSA" expects ASN.1/DER encoding.
        String headerAlg = null;
        try {
            // Decode the signature part
            byte[] jwsSignatureBytes = Base64.getUrlDecoder().decode(parts[2]);
            byte[] derSignature = convertP1363ToDER(jwsSignatureBytes);

            // Decode the header. Retrieve the EC hashDesignator. Lookup the
            // corresponding signature algorithm.
            String encodedHeader = parts[0];
            byte[] headerDecoded = Base64.getUrlDecoder().decode(encodedHeader);
            JsonObject headers = null;
            try (final JsonReader jsonReader = Json.createReader(ByteIterator.ofBytes(headerDecoded).asInputStream())) {
                headers = jsonReader.readObject();
            }
            headerAlg = resolveAlgorithm(headers, evidence);

            // Retrieve the user's publicKey
            PublicKey publicKey = resolvePublicKey(headers, forceKeyRefresh);
            if (publicKey == null) {
                log.debug("Public key could not be resolved.");
                return false;
            }
            if (publicKey instanceof ECPublicKey && !isCanonicalSignature((ECPublicKey) publicKey, jwsSignatureBytes)) {
                log.debug("ECDSA signature length does not match the curve of the key.");
                return false;
            }
            if (publicKey instanceof ECPublicKey && !curveMatchesAlgorithm((ECPublicKey) publicKey, headerAlg)) {
                log.debug("Token algorithm does not match the public key curve (RFC 7518 section 3.4).");
                return false;
            }

            // Initialize the Signature object
            Signature verifier = Signature.getInstance(headerAlg);
            verifier.initVerify(publicKey);
            verifier.update(signedDataBytes);

            // Perform the verification
            boolean verfiedSig = verifier.verify(derSignature);
            log.debug("Signature verifcation is: " + verfiedSig);
            return verfiedSig;

        } catch (IOException e) {
            throw log.errorCreatingEncodeDER(e.getMessage());
        } catch (NoSuchAlgorithmException ee) {
            throw log.unknownSignatureAlgorithm(headerAlg);
        } catch (InvalidKeyException eee) {
            if (retryOnVerificationFailure && !forceKeyRefresh) {
                // after a key rotation the cached key may be of another type: let the forced-refresh retry run
                log.debugf("Public key cannot verify this signature, retrying with a refreshed key. [%s]", eee.getMessage());
                return false;
            }
            throw log.invalidPublicKeyUsedInValidation(eee.getMessage());
        } catch (SignatureException eeee) {
            throw log.unableToValidateSignature(eeee.getMessage());
        } catch (Exception cause) {
            throw log.tokenRealmJwtSignatureCheckFailed(cause);
        }
    }

    /**
     * The JWS signature is exactly the fixed-length R and S values of the key's curve,
     * concatenated; any other length would let one signature be re-encoded into other accepted tokens.
     */
    private static boolean isCanonicalSignature(ECPublicKey publicKey, byte[] p1363Signature) {
        int fieldSize = publicKey.getParams().getCurve().getField().getFieldSize();
        return p1363Signature.length == 2 * ((fieldSize + 7) / 8);
    }

    /**
     * RFC 7518 section 3.4 pins each ECDSA algorithm to one curve: ES256 to P-256, ES384 to P-384 and
     * ES512 to P-521. JCA's {@code SHAnnnwithECDSA} does not enforce this (e.g. {@code SHA256withECDSA}
     * verifies happily against a P-521 key), so the key's curve is checked against the token algorithm.
     */
    private static boolean curveMatchesAlgorithm(ECPublicKey publicKey, String signatureAlgorithm) {
        int fieldSize = publicKey.getParams().getCurve().getField().getFieldSize();
        switch (signatureAlgorithm) {
            case "SHA256withECDSA":
                return fieldSize == 256; // P-256
            case "SHA384withECDSA":
                return fieldSize == 384; // P-384
            case "SHA512withECDSA":
                return fieldSize == 521; // P-521
            default:
                return false;
        }
    }

    /**
     * Converts a (P1363 signature) raw JWS concatenated R+S signature to ASN.1 DER format.
     * @param p1363Sig The raw bytes of the P1363 signature
     * @return The DER encoded signature bytes
     */
    private byte[] convertP1363ToDER(byte[] p1363Sig) throws IOException {
        if (p1363Sig.length % 2 != 0) {
            throw new IllegalArgumentException("Invalid P1363 signature length.");
        }

        int halfLength = p1363Sig.length / 2;

        // Split into r and s components
        byte[] rBytes = Arrays.copyOfRange(p1363Sig, 0, halfLength);
        byte[] sBytes = Arrays.copyOfRange(p1363Sig, halfLength, p1363Sig.length);

        // Convert to BigInteger (1 ensures positive signum to prevent negative interpretation)
        BigInteger r = new BigInteger(1, rBytes);
        BigInteger s = new BigInteger(1, sBytes);

        return encodeDER(r, s);
    }

    private byte[] encodeDER(BigInteger r, BigInteger s) throws IOException {
        byte[] rDer = r.toByteArray();
        byte[] sDer = s.toByteArray();

        ByteArrayOutputStream baos = new ByteArrayOutputStream();

        // Write the Sequence Header (0x30)
        baos.write(0x30);

        // Total length = (Type + Len + rContent) + (Type + Len + sContent)
        int totalLength = (2 + rDer.length) + (2 + sDer.length);
        writeDerLength(baos, totalLength);

        // Write r as an Integer (0x02)
        baos.write(0x02);
        writeDerLength(baos, rDer.length);
        baos.write(rDer);

        // Write s as an Integer (0x02)
        baos.write(0x02);
        writeDerLength(baos, sDer.length);
        baos.write(sDer);

        return baos.toByteArray();
    }

    /**
     * Writes a DER/BER length octet (or octets) per X.690: short form (a single byte,
     * high bit clear) for lengths 0-127, long form (a lead byte announcing how many
     * big-endian length bytes follow) for lengths >= 128. P-521/ES512 signature
     * components make the enclosing SEQUENCE's content length exceed 127, which the
     * short-form-only encoding previously used here could not represent.
     */
    private void writeDerLength(ByteArrayOutputStream baos, int length) {
        if (length < 0x80) {
            baos.write(length);
            return;
        }
        byte[] lengthBytes = BigInteger.valueOf(length).toByteArray();
        if (lengthBytes.length > 1 && lengthBytes[0] == 0) {
            // strip the BigInteger sign-guard byte; DER length octets are unsigned
            lengthBytes = Arrays.copyOfRange(lengthBytes, 1, lengthBytes.length);
        }
        baos.write(0x80 | lengthBytes.length);
        baos.write(lengthBytes, 0, lengthBytes.length);
    }

    private boolean hasValidAudience(JsonObject claims) throws RealmUnavailableException {
        if (this.audiences.isEmpty()) return true;

        JsonValue audience = claims.get("aud");

        if (audience == null) {
            log.debug("Token does not contain an audience claim");
            return false;
        }

        JsonArray audClaimArray;

        if (JsonValue.ValueType.STRING.equals(audience.getValueType())) {
            audClaimArray = Json.createArrayBuilder().add(audience).build();
        } else {
            audClaimArray = (JsonArray) audience;
        }

        boolean valid = audClaimArray.stream()
                .map(jsonValue -> (JsonString) jsonValue)
                .anyMatch(audience1 -> audiences.contains(audience1.getString()));

        if (!valid) {
            log.debugf("Audience check failed. Provided [%s] but was expected [%s].", audClaimArray.toArray(), this.audiences);
        }

        return valid;
    }

    private boolean hasValidIssuer(JsonObject claims) throws RealmUnavailableException {
        if (this.issuers.isEmpty()) return true;

        String issuer = claims.getString("iss", null);

        if (issuer == null) {
            log.debug("Token does not contain an issuer claim");
            return false;
        }

        boolean valid = this.issuers.contains(issuer);

        if (!valid) {
            log.debugf("Issuer check failed. Provided [%s] but was expected [%s].", issuer, this.issuers);
        }

        return valid;
    }

    private Signature createSignature(String encodedHeader, String encodedClaims, CommonTokenEvidence evidence, boolean forceKeyRefresh) throws NoSuchAlgorithmException, SignatureException, RealmUnavailableException {

        byte[] headerDecoded = Base64.getUrlDecoder().decode(encodedHeader);
        JsonObject headers = null;
        try (final JsonReader jsonReader = Json.createReader(ByteIterator.ofBytes(headerDecoded).asInputStream())) {
            headers = jsonReader.readObject();
        }

        String headerAlg = resolveAlgorithm(headers, evidence);
        Signature signature = Signature.getInstance(headerAlg);
        try {
            PublicKey publicKey = resolvePublicKey(headers, forceKeyRefresh);
            if (publicKey == null) {
                log.debug("Public key could not be resolved.");
                return null;
            }
            signature.initVerify(publicKey);
        } catch (InvalidKeyException e) {
            log.error(e.getMessage());
            return null;
        }

        signature.update((encodedHeader + "." + encodedClaims).getBytes());

        return signature;
    }

    private String resolveAlgorithm(JsonObject headers, CommonTokenEvidence evidence) {
        JsonString algClaim = (JsonString) headers.get("alg");

        if (algClaim == null) {
            throw log.tokenRealmJwtSignatureInvalidAlgorithm("not_provided");
        }

        String algorithm = algClaim.getString();

        log.debugf("Token is using algorithm [%s]", algorithm);

        String sigAlgorithm = evidence.algorithmLookup(algorithm);
        if (sigAlgorithm == null) {
            throw log.tokenRealmJwtSignatureInvalidAlgorithm(algorithm);
        }
        return sigAlgorithm;
    }

    private PublicKey resolvePublicKey(JsonObject headers, boolean forceKeyRefresh) {
        JsonString kid = headers.getJsonString("kid");
        JsonString jku = headers.getJsonString("jku");
        JsonString alg = (JsonString) headers.get("alg");
        boolean ellipticCurve = alg != null && alg.getString().startsWith("ES");
        return keyManager.resolve(kid != null ? kid.getString() : null, jku != null ? jku.getString() : null,
                forceKeyRefresh, ellipticCurve);
    }

    private static long currentTimeInSeconds() {
        return System.currentTimeMillis() / 1000;
    }

    public static class Builder {
        private static final int CONNECTION_TIMEOUT = 2000;//2s
        private static final int MIN_TIME_BETWEEN_REQUESTS = 10000; // 10s

        private Set<String> issuers = new LinkedHashSet<>();
        private Set<String> audience = new LinkedHashSet<>();
        private Set<String> allowedJkuValues = new LinkedHashSet<>();
        private PublicKey publicKey;
        private URL publicKeyUrl;
        private Map<String, PublicKey> namedKeys = new LinkedHashMap<>();
        private HostnameVerifier hostnameVerifier;
        private SSLContext sslContext;
        private long updateTimeout = 120000;
        private int connectionTimeout = CONNECTION_TIMEOUT;
        private int readTimeout = CONNECTION_TIMEOUT;
        private int minTimeBetweenRequests = MIN_TIME_BETWEEN_REQUESTS;
        private URL jkuFallbackUrl;
        private boolean retryOnVerificationFailure = false;

        private Builder() {
        }

        /**
         * <p>Defines one or more string values representing an unique identifier for the entities that are allowed as issuers of a given JWT. During validation
         * JWT tokens must have a <code>iss</code> claim that contains one of the values defined here.
         *
         * <p>If not provided, the validator will not perform validations based on the issuer claim.
         *
         * @param issuer one or more string values representing the valid issuers
         * @return this instance
         */
        public Builder issuer(String... issuer) {
            this.issuers.addAll(asList(issuer));
            return this;
        }

        /**
         * <p>Defines one or more string values representing the audiences supported by this configuration. During validation JWT tokens
         * must have an <code>aud</code> claim that contains one of the values defined here.
         *
         * <p>If not provided, the validator will not perform validations based on the audience claim.
         *
         * @param audience one or more string values representing the valid audiences
         * @return this instance
         */
        public Builder audience(String... audience) {
            this.audience.addAll(asList(audience));
            return this;
        }

        /**
         * <p>A default public key in its PEM format used to validate the signature of tokens without <code>kid</code> header parameter.
         *
         * <p>If not provided, the validator will not validate signatures.
         *
         * @param publicKeyPem the public key in its PEM format
         * @return this instance
         */
        public Builder publicKey(byte[] publicKeyPem) {
            Iterator<PemEntry<?>> pemEntryIterator = Pem.parsePemContent(CodePointIterator.ofUtf8Bytes(publicKeyPem));
            PublicKey publicKey = pemEntryIterator.next().tryCast(PublicKey.class);

            if (publicKey == null) {
                throw log.tokenRealmJwtInvalidPublicKeyPem();
            }

            this.publicKey = publicKey;

            return this;
        }

        /**
         * <p>A default {@link PublicKey} format used to validate the signature of tokens without <code>kid</code> header parameter.
         *
         * <p>If not provided, the validator will not validate signatures.
         *
         * @param publicKey the public key in its PEM format
         * @return this instance
         */
        public Builder publicKey(PublicKey publicKey) {
            this.publicKey = publicKey;
            return this;
        }

        /**
         * <p>A {@link PublicKey} map, which is used for validating tokens with <code>kid</code> and without <code>jku</code> header parameter.
         *
         * @param namedKeys map of public keys for toen verification, where the maps key stand for kid
         * @return this instance
         */
        public Builder publicKeys(Map<String, PublicKey> namedKeys) {
            this.namedKeys.putAll(namedKeys);
            return this;
        }

        /**
         * <p>A predefined {@link SSLContext} that will be used to connect to the jku endpoint when retrieving remote keys. This configuration is mandatory
         * if using jku claims.
         *
         * @param sslContext the SSL context
         * @return this instance
         */
        public Builder useSslContext(SSLContext sslContext) {
            this.sslContext = sslContext;
            return this;
        }

        /**
         * <p>A {@link HostnameVerifier} that will be used to validate the hostname when using SSL/TLS. This configuration is mandatory
         * if using jku claims.
         *
         * @param hostnameVerifier the hostname verifier
         * @return this instance
         */
        public Builder useSslHostnameVerifier(HostnameVerifier hostnameVerifier) {
            this.hostnameVerifier = hostnameVerifier;
            return this;
        }

        /**
         * <p>A timeout for cached jwks when using jku claim. After this timeout, the keys of need to be re-cached before use.
         * Default value is 2 minutes.
         *
         * @param timeout timeout in ms before keys needs to be re-cached
         * @return this instance
         */
        public Builder setJkuTimeout(long timeout) {
            this.updateTimeout = timeout;
            return this;
        }

        /**
         * Sets the connection timeout to a specified timeout, in milliseconds. A non-zero value specifies the timeout when connecting
         * to a resource. A timeout of zero is interpreted as an infinite timeout.
         * @param connectionTimeout the connection timeout
         * @return this instance
         */
        public Builder connectionTimeout(int connectionTimeout) {
            this.connectionTimeout = connectionTimeout;
            return this;
        }

        /**
         * Sets the read timeout to a specified timeout, in milliseconds. A non-zero value specifies the timeout when reading
         * from Input stream when a connection is established to a resource. A timeout of zero is interpreted as an infinite timeout.
         * @param readTimeout the read timeout
         * @return this instance
         */
        public Builder readTimeout(int readTimeout) {
            this.readTimeout = readTimeout;
            return this;
        }

        /**
         * <p>The time in which there will be no more requests to retrieve
         * the keys from the jkws URL.</p>
         *
         * @param minTimeBetweenRequests The time in millis
         * @return this instance
         */
        public Builder setJkuMinTimeBetweenRequests(int minTimeBetweenRequests) {
            this.minTimeBetweenRequests = minTimeBetweenRequests;
            return this;
        }

        /**
         * One or more string values representing the jku values that are supported by this configuration.
         * During JWT validation, if the jku header parameter is present in a token, it must exactly match
         * one of the strings defined here or token validation will fail.
         *
         * @param allowedJkuValues the allowed values for the jku header parameter
         * @return this instance
         */
        public Builder setAllowedJkuValues(String... allowedJkuValues) {
            this.allowedJkuValues.addAll(asList(allowedJkuValues));
            return this;
        }

        /**
         * <p>Configures a fallback JWK Set URL used to resolve the public key of a JWT
         * that carries a <code>kid</code> header but no <code>jku</code> header.
         *
         * <p>Many OIDC providers (for example Auth0, Microsoft EntraID, Okta) issue
         * tokens that include <code>kid</code> but never <code>jku</code>. With this
         * option configured, the validator treats such tokens as if the JWT's
         * <code>jku</code> header had been the configured URL, reusing the same JWK
         * caching and rotation logic that applies to in-token <code>jku</code> values.
         *
         * <p>The configured URL must also be listed in {@link #setAllowedJkuValues(String...)};
         * this preserves the guard that applies to the in-token <code>jku</code> path.
         *
         * <p>When both {@link #publicKeys(Map)} and this fallback are configured, the
         * named keys take precedence: the fallback is consulted only when the token's
         * <code>kid</code> is not present in the configured named keys map.
         *
         * @param jkuFallbackUrl the JWK Set URL used as fallback for <code>kid</code>-only tokens
         * @return this instance
         * @throws IllegalArgumentException if the given value is not a valid URL
         */
        public Builder setJkuFallbackUrl(String jkuFallbackUrl) {
            checkNotNullParam("jkuFallbackUrl", jkuFallbackUrl);
            try {
                URI uri = new URI(jkuFallbackUrl);
                if (!"https".equalsIgnoreCase(uri.getScheme())) {
                    throw new IllegalArgumentException("jku fallback URL must use HTTPS, got: " + uri.getScheme());
                }
                this.jkuFallbackUrl = uri.toURL();
            } catch (URISyntaxException | MalformedURLException | IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid jku fallback URL: " + jkuFallbackUrl, e);
            }
            return this;
        }

        /**
         * <p>Configures a remote URL from which to retrieve a single PEM-encoded public key, used to
         * validate tokens that carry no <code>kid</code> header (an alternative to inlining a key via
         * {@link #publicKey(byte[])}).
         *
         * <p>This URL is <em>not</em> required to appear in {@link #setAllowedJkuValues(String...)}.
         *
         * @param publicKeyUrl the URL of the remote endpoint serving a PEM-encoded public key
         * @return this instance
         * @throws IllegalArgumentException if the given value is not a valid HTTPS URL
         */
        public Builder setPublicKeyUrl(String publicKeyUrl) {
            checkNotNullParam("publicKeyUrl", publicKeyUrl);
            try {
                URI uri = new URI(publicKeyUrl);
                if (!"https".equalsIgnoreCase(uri.getScheme())) {
                    throw new IllegalArgumentException("public key URL must use HTTPS, got: " + uri.getScheme());
                }
                this.publicKeyUrl = uri.toURL();
            } catch (URISyntaxException | MalformedURLException | IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid public key URL: " + publicKeyUrl, e);
            }
            return this;
        }

        /**
         * <p>Controls whether, after a failed signature verification against a URL-backed key source
         * (the in-token <code>jku</code>, {@link #setJkuFallbackUrl(String)}, or
         * {@link #setPublicKeyUrl(String)}), the validator attempts one forced-refresh retry.
         *
         * <p> The refresh bypass the source's cache freshness check, but still subject to its rate limiter
         * ({@link #setJkuMinTimeBetweenRequests(int)}).
         *
         * <p>Defaults to {@code false}: a token with a deliberately invalid signature would otherwise
         * force an extra remote lookup on every request.
         *
         * @param retryOnVerificationFailure whether to attempt the forced-refresh retry
         * @return this instance
         */
        public Builder setRetryOnVerificationFailure(boolean retryOnVerificationFailure) {
            this.retryOnVerificationFailure = retryOnVerificationFailure;
            return this;
        }

        /**
         * Returns a {@link JwtValidator} instance based on all the configuration provided with this builder.
         *
         * @return a new {@link JwtValidator} instance with all the given configuration
         */
        public JwtValidator build() {
            return new JwtValidator(this);
        }
    }
}
