/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.auth.realm.token.validator;

import static org.wildfly.security.auth.realm.token._private.ElytronMessages.log;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;

import jakarta.json.Json;

import org.wildfly.security.jose.jwk.JWK;
import org.wildfly.security.jose.jwk.JWKParser;
import org.wildfly.security.jose.jwk.JsonWebKeySet;
import org.wildfly.security.jose.jwk.JsonWebKeySetUtil;
import org.wildfly.security.jose.jwks.JwksCache;
import org.wildfly.security.jose.jwks.JwksConfig;
import org.wildfly.security.jose.jwks.JwksException;
import org.wildfly.security.jose.util.JsonSerialization;

/**
 * Owns every key-resolution strategy {@link JwtValidator} supports.
 *
 * <p>{@code jku} is accepted as a parameter rather than fixed configuration because
 * it comes from the token itself and varies per call.
 *
 * @author <a href="mailto:rojeda@redhat.com">Raul Ojeda Robles</a>
 */
class TokenKeyManager {

    private final Set<String> allowedJkuValues;
    private final Map<String, PublicKey> namedKeys;
    private final PublicKey defaultPublicKey;
    private final URL jkuFallbackUrl;
    private final URL publicKeyUrl;
    /** Keys from {@code jku} / {@link #jkuFallbackUrl}. Each key is cached under {@code keyType|kid} so that an RSA
     * key and an EC key sharing a {@code kid} don't overwrite each other and the one matching the token's algorithm
     * is selected at resolution time. */
    private final JwksCache jwksCache;

    /** Backs {@link #publicKeyUrl}. A separate instance from {@link #jwksCache}:
     * different content format (single PEM key, not a JWKS document). */
    private final JwksCache publicKeyUrlCache;

    TokenKeyManager(SSLContext sslContext, HostnameVerifier hostnameVerifier, long updateTimeout,
                    int connectionTimeout, int readTimeout, int minTimeBetweenRequests,
                    Set<String> allowedJkuValues, Map<String, PublicKey> namedKeys, PublicKey defaultPublicKey,
                    URL jkuFallbackUrl, URL publicKeyUrl) {
        this.allowedJkuValues = allowedJkuValues;
        this.namedKeys = namedKeys;
        this.defaultPublicKey = defaultPublicKey;
        this.jkuFallbackUrl = jkuFallbackUrl;
        this.publicKeyUrl = publicKeyUrl;

        HostnameVerifier hv = hostnameVerifier != null ? hostnameVerifier : HttpsURLConnection.getDefaultHostnameVerifier();

        if (sslContext != null) {
            this.jwksCache = new JwksCache(JwksConfig.builder()
                    .fetcher(new JdkJwksFetcher(sslContext, hv, connectionTimeout, readTimeout))
                    .keySetParser(TokenKeyManager::parseKeysByKidAndType)
                    .cacheTtlMs(updateTimeout)
                    .minTimeBetweenRequestsMs(minTimeBetweenRequests)
                    .preserveStaleOnFailure(false)
                    .build());
        } else {
            log.tokenRealmJwtNoSSLIgnoringJku();
            this.jwksCache = null;
        }

        if (sslContext != null && publicKeyUrl != null) {
            this.publicKeyUrlCache = new JwksCache(JwksConfig.builder()
                    .fetcher(new JdkJwksFetcher(sslContext, hv, connectionTimeout, readTimeout))
                    .keySetParser(PemPublicKeySetParser.INSTANCE)
                    .cacheTtlMs(updateTimeout)
                    .minTimeBetweenRequestsMs(minTimeBetweenRequests)
                    .preserveStaleOnFailure(true)
                    .build());
        } else {
            this.publicKeyUrlCache = null;
        }
    }

    /**
     * Parses a JWK Set, keying every supported key by {@code keyType|kid} so that an RSA key and an EC key sharing a
     * {@code kid} can both be cached and the one matching the token's algorithm is selected at resolution time. A key
     * that cannot be used is skipped so the others remain usable.
     */
    private static Map<String, PublicKey> parseKeysByKidAndType(byte[] rawBytes) throws JwksException {
        JsonWebKeySet jwks;
        try {
            jwks = JsonSerialization.readValue(rawBytes, JsonWebKeySet.class);
        } catch (IOException | RuntimeException e) {
            throw new JwksException("Malformed JWKS content", e);
        }
        if (jwks == null || jwks.getKeys() == null) {
            throw new JwksException("Malformed JWKS content: no \"keys\" array");
        }
        Map<String, PublicKey> result = new HashMap<>();
        for (JWK jwk : jwks.getKeys()) {
            try {
                if (JsonWebKeySetUtil.SUPPORTED_KEY_TYPE.test(jwk)) {
                    result.put(cacheKey(jwk.getKeyId(), jwk.getKeyType()), JWKParser.toPublicKey(jwk));
                }
            } catch (RuntimeException e) {
                log.debugf(e, "Ignoring JWK with kid '%s' that cannot be used", jwk == null ? null : jwk.getKeyId());
            }
        }
        return result;
    }

    /** Cache key combining the key type ({@code RSA}/{@code EC}) and {@code kid} so the two types never collide. */
    private static String cacheKey(String kid, String keyType) {
        return keyType + "|" + kid;
    }

    /**
     * {@code true} if any key source at all is configured — used by {@link JwtValidator} to decide
     * whether it should skip signature verification entirely (parser-only mode).
     */
    boolean hasAnyKeySource() {
        return defaultPublicKey != null || jwksCache != null || !namedKeys.isEmpty()
                || jkuFallbackUrl != null || publicKeyUrl != null;
    }

    /**
     * Resolves the public key that should be used to verify a token carrying the given {@code kid}
     * and {@code jku} header values (either may be {@code null}).
     *
     * @param kid the token's {@code kid} header value, or {@code null}
     * @param jku the token's {@code jku} header value, or {@code null}
     * @param forceRefresh if {@code true}, bypasses TTL-based cache freshness for whichever URL-backed
     *                      source ends up being consulted (still subject to that source's rate limiter)
     * @param ellipticCurve {@code true} to resolve remote JWK Set keys of type EC (elliptic curve token evidence),
     *                      {@code false} to resolve remote JWK Set keys of type RSA (bearer token evidence)
     * @return the resolved public key, or {@code null} if none could be resolved
     */
    PublicKey resolve(String kid, String jku, boolean forceRefresh, boolean ellipticCurve) {
        JwksCache cache = jwksCache;
        String keyType = ellipticCurve ? "EC" : "RSA";
        if (kid == null) {
            if (publicKeyUrlCache != null) {
                PublicKey remoteKey = publicKeyUrlCache.getAnyKey(publicKeyUrl, forceRefresh);
                if (remoteKey != null) {
                    return remoteKey;
                }
                log.debug("Could not resolve key via publicKeyUrl. Falling back to default public key.");
            }
            if (defaultPublicKey == null) {
                log.debug("Default public key not configured. Cannot validate token without kid claim.");
                return null;
            }
            return defaultPublicKey;
        }
        if (jku != null) {
            if (cache == null) {
                log.debugf("Cannot validate token with jku [%s]. SSL is not configured and jku claim is not supported.", Json.createValue(jku));
                return null;
            }
            if (!allowedJkuValues.contains(jku)) {
                log.debug("Cannot validate token, jku value is not allowed");
                return null;
            }
            try {
                return cache.getPublicKey(cacheKey(kid, keyType), new URL(jku), forceRefresh);
            } catch (MalformedURLException e) {
                log.debug("Invalid jku URL.");
                return null;
            }
        } else {
            PublicKey res = namedKeys.get(kid);
            if (res != null) {
                return res;
            }
            if (jkuFallbackUrl != null) {
                if (kid.isEmpty()) {
                    // an empty kid is looked up like any other kid in the token's jku and in the named keys,
                    // but it is never resolved against the fallback JWK Set URL
                    log.debug("Empty kid claim. Cannot resolve key.");
                    return null;
                }
                if (cache == null) {
                    log.debugf("Cannot use jku fallback URL [%s]. SSL is not configured.", jkuFallbackUrl);
                    return null;
                }
                if (!allowedJkuValues.contains(jkuFallbackUrl.toString())) {
                    log.debug("Cannot validate token, jku fallback URL is not allowed");
                    return null;
                }
                return cache.getPublicKey(cacheKey(kid, keyType), jkuFallbackUrl, forceRefresh);
            }
            if (namedKeys.isEmpty()) {
                log.debug("Cannot validate token with kid claim.");
            } else {
                log.debug("Unknown kid.");
            }
            return null;
        }
    }
}
