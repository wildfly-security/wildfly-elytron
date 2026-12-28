/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.jose.jwks;

import static org.wildfly.common.Assert.checkNotNullParam;
import static org.wildfly.security.jose.jwks.ElytronMessages.log;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import org.wildfly.security.jose.jwk.JWK;
import org.wildfly.security.jose.jwk.JWKParser;
import org.wildfly.security.jose.jwk.JsonWebKeySet;
import org.wildfly.security.jose.util.JsonSerialization;

/**
 * Immutable configuration for a {@link JwksCache} instance.
 *
 * <p>All parameters are fixed at construction time via the {@link Builder}.
 *
 * @author <a href="mailto:rojeda@redhat.com">Raul Ojeda Robles</a>
 */
public final class JwksConfig {

    private final JwksFetcher fetcher;
    private final Predicate<JWK> keyFilter;
    private final String preferredAlgorithm;
    private final JwksKeySetParser keySetParser;
    private final long cacheTtlMs;
    private final long minTimeBetweenRequestsMs;
    private final boolean preserveStaleOnFailure;
    private final boolean sharedAcrossUrls;

    private JwksConfig(Builder builder) {
        this.fetcher = builder.fetcher;
        this.keyFilter = builder.keyFilter;
        this.preferredAlgorithm = builder.preferredAlgorithm;
        this.keySetParser = builder.keySetParser != null ? builder.keySetParser
                : defaultKeySetParser(builder.keyFilter, builder.preferredAlgorithm);
        this.cacheTtlMs = builder.cacheTtlMs;
        this.minTimeBetweenRequestsMs = builder.minTimeBetweenRequestsMs;
        this.preserveStaleOnFailure = builder.preserveStaleOnFailure;
        this.sharedAcrossUrls = builder.sharedAcrossUrls;
    }

    /**
     * Parses a JWK Set document. A key that cannot be used (missing or invalid key material, unsupported curve) is
     * skipped so the other keys remain usable, and members other than {@code keys} are ignored (RFC 7517).
     *
     * <p>The returned map keeps the keys in the order {@link #orderByAlgorithm} put them in, so that
     * {@link JwksCache#getAnyKey(java.net.URL)} and {@link JwksCache#getAnyEntry(java.net.URL)} return the key
     * best suited to {@code preferredAlgorithm}.
     */
    private static JwksKeySetParser defaultKeySetParser(Predicate<JWK> keyFilter, String preferredAlgorithm) {
        return rawBytes -> {
            JsonWebKeySet jwks;
            try {
                jwks = JsonSerialization.readValue(rawBytes, JsonWebKeySet.class);
            } catch (RuntimeException e) {
                throw log.malformedJwksContent(e);
            }
            if (jwks == null || jwks.getKeys() == null) {
                throw log.malformedJwksContentNoKeysArray();
            }
            Map<String, PublicKey> result = new LinkedHashMap<>();
            for (JWK jwk : orderByAlgorithm(jwks.getKeys(), preferredAlgorithm)) {
                try {
                    if (keyFilter.test(jwk)) {
                        result.put(jwk.getKeyId(), JWKParser.toPublicKey(jwk));
                    }
                } catch (RuntimeException e) {
                    log.jwkIgnored(jwk == null ? null : jwk.getKeyId(), e);
                }
            }
            return result;
        };
    }

    /**
     * The given keys ordered by how well they suit {@code preferredAlgorithm}: first those declaring it, then those
     * declaring no {@code alg} at all (which RFC 7517 leaves usable with any algorithm), then the rest. Keys keep
     * their document order within each group, and are returned in document order when no algorithm is preferred.
     */
    private static List<JWK> orderByAlgorithm(JWK[] keys, String preferredAlgorithm) {
        if (preferredAlgorithm == null) {
            return Arrays.asList(keys);
        }
        List<JWK> ordered = new ArrayList<>(Arrays.asList(keys));
        ordered.sort(Comparator.comparingInt(jwk -> algorithmRank(jwk, preferredAlgorithm)));
        return ordered;
    }

    private static int algorithmRank(JWK jwk, String preferredAlgorithm) {
        String algorithm = jwk == null ? null : jwk.getAlgorithm();
        if (preferredAlgorithm.equals(algorithm)) {
            return 0;
        }
        return algorithm == null ? 1 : 2;
    }

    public JwksFetcher getFetcher() {
        return fetcher;
    }

    public Predicate<JWK> getKeyFilter() {
        return keyFilter;
    }

    public String getPreferredAlgorithm() {
        return preferredAlgorithm;
    }

    public JwksKeySetParser getKeySetParser() {
        return keySetParser;
    }

    public long getCacheTtlMs() {
        return cacheTtlMs;
    }

    public long getMinTimeBetweenRequestsMs() {
        return minTimeBetweenRequestsMs;
    }

    public boolean isPreserveStaleOnFailure() {
        return preserveStaleOnFailure;
    }

    public boolean isSharedAcrossUrls() {
        return sharedAcrossUrls;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private JwksFetcher fetcher;
        private Predicate<JWK> keyFilter;
        private String preferredAlgorithm;
        private JwksKeySetParser keySetParser;
        private long cacheTtlMs = 120_000;
        private long minTimeBetweenRequestsMs = 10_000;
        private boolean preserveStaleOnFailure = true;
        private boolean sharedAcrossUrls;

        private Builder() {
        }

        public Builder fetcher(JwksFetcher fetcher) {
            this.fetcher = fetcher;
            return this;
        }

        public Builder keyFilter(Predicate<JWK> keyFilter) {
            this.keyFilter = keyFilter;
            return this;
        }

        /**
         * The algorithm the caller intends to use the key with, matched against the JWK {@code alg} parameter to
         * decide which key {@link JwksCache#getAnyKey(java.net.URL)} and {@link JwksCache#getAnyEntry(java.net.URL)}
         * return. A key declaring the algorithm wins, then one declaring none, then any other key still passing the
         * key filter, so a provider that registers one key per algorithm no longer hands out an arbitrary one.
         * Defaults to {@code null}, meaning the keys are left in the order the JWKS lists them. Only meaningful for
         * the default JWKS parsing strategy, like {@link #keyFilter(Predicate)}.
         *
         * @param preferredAlgorithm the JWK {@code alg} value to prefer, or {@code null} for no preference
         * @return this instance
         */
        public Builder preferredAlgorithm(String preferredAlgorithm) {
            this.preferredAlgorithm = preferredAlgorithm;
            return this;
        }

        /**
         * Overrides how a raw fetched response body is turned into the keys.
         * If not called, {@link JwksCache} parses the response as a JWKS (JSON Web Key Set).
         *
         * @param keySetParser the parsing strategy to use
         * @return this instance
         */
        public Builder keySetParser(JwksKeySetParser keySetParser) {
            this.keySetParser = keySetParser;
            return this;
        }

        public Builder cacheTtlMs(long cacheTtlMs) {
            this.cacheTtlMs = cacheTtlMs;
            return this;
        }

        public Builder minTimeBetweenRequestsMs(long minTimeBetweenRequestsMs) {
            this.minTimeBetweenRequestsMs = minTimeBetweenRequestsMs;
            return this;
        }

        /**
         * What a failed fetch does with the keys already cached, which are kept in both cases. When {@code true}
         * (the default), they stay in use as if they had just been fetched. When {@code false}, they stay in use only
         * until they expire.
         *
         * @param preserveStaleOnFailure whether a failed fetch extends the use of the cached keys
         * @return this instance
         */
        public Builder preserveStaleOnFailure(boolean preserveStaleOnFailure) {
            this.preserveStaleOnFailure = preserveStaleOnFailure;
            return this;
        }

        /**
         * When {@code true}, all URLs share a single cache entry: keys fetched from any URL replace the cached keys,
         * so at most one entry is kept. Used when the JWKS URL is derived from each request (for example an OIDC
         * relative auth server URL), so that the cache does not grow with every host name. Defaults to {@code false}
         * (one entry per URL).
         *
         * @param sharedAcrossUrls whether all URLs share one cache entry
         * @return this instance
         */
        public Builder sharedAcrossUrls(boolean sharedAcrossUrls) {
            this.sharedAcrossUrls = sharedAcrossUrls;
            return this;
        }

        public JwksConfig build() {
            checkNotNullParam("fetcher", fetcher);
            if (keySetParser == null) {
                // keyFilter is only meaningful for the default JWKS parsing strategy(non PEM)
                checkNotNullParam("keyFilter", keyFilter);
            }
            return new JwksConfig(this);
        }
    }
}
