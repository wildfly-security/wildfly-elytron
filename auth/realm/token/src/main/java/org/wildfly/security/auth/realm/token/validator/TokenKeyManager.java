/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.auth.realm.token.validator;

import static org.wildfly.security.auth.realm.token._private.ElytronMessages.log;

import java.net.MalformedURLException;
import java.net.URL;
import java.security.PublicKey;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;

import jakarta.json.Json;

import org.wildfly.security.jose.jwk.JsonWebKeySetUtil;
import org.wildfly.security.jose.jwks.JwksCache;
import org.wildfly.security.jose.jwks.JwksConfig;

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
    /** RSA keys from {@code jku} / {@link #jkuFallbackUrl}, used for bearer (RSA signed) tokens. */
    private final JwksCache jwksCache;

    /** EC keys from {@code jku} / {@link #jkuFallbackUrl}, used only for elliptic curve token evidence, so that an
     * EC key can never replace the RSA key a bearer token needs (and vice versa) when both share a {@code kid}. */
    private final JwksCache ecJwksCache;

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
            this.jwksCache = jkuCache("RSA", sslContext, hv, updateTimeout, connectionTimeout, readTimeout,
                    minTimeBetweenRequests);
            this.ecJwksCache = jkuCache("EC", sslContext, hv, updateTimeout, connectionTimeout, readTimeout,
                    minTimeBetweenRequests);
        } else {
            log.tokenRealmJwtNoSSLIgnoringJku();
            this.jwksCache = null;
            this.ecJwksCache = null;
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
     * Creates the cache of the keys of the given type ({@code RSA} or {@code EC}) from JWK Set URLs. A failed refresh
     * keeps the keys already cached until they expire.
     */
    private static JwksCache jkuCache(String keyType, SSLContext sslContext, HostnameVerifier hostnameVerifier,
                                      long updateTimeout, int connectionTimeout, int readTimeout, int minTimeBetweenRequests) {
        return new JwksCache(JwksConfig.builder()
                .fetcher(new JdkJwksFetcher(sslContext, hostnameVerifier, connectionTimeout, readTimeout))
                .keyFilter(JsonWebKeySetUtil.SUPPORTED_KEY_TYPE.and(jwk -> keyType.equals(jwk.getKeyType())))
                .cacheTtlMs(updateTimeout)
                .minTimeBetweenRequestsMs(minTimeBetweenRequests)
                .preserveStaleOnFailure(false)
                .build());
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
        JwksCache cache = ellipticCurve ? ecJwksCache : jwksCache;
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
                return cache.getPublicKey(kid, new URL(jku), forceRefresh);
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
                return cache.getPublicKey(kid, jkuFallbackUrl, forceRefresh);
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
