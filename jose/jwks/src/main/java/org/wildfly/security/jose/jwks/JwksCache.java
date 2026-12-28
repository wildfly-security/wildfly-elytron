/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.jose.jwks;

import static org.wildfly.common.Assert.checkNotNullParam;
import static org.wildfly.security.jose.jwks.ElytronMessages.log;

import java.io.IOException;
import java.net.URL;
import java.security.PublicKey;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Unified thread-safe cache component to allow concurrent fetches.
 *
 * <p>Fetches raw responses from remote endpoints via a pluggable {@link JwksFetcher}, parses them via a
 * pluggable {@link JwksKeySetParser} (JWKS/JSON by default), and caches the result per URL with
 * configurable TTL and rate limiting.
 *
 * <p>Fetched keys are used until {@code max(cacheTtlMs, minTimeBetweenRequestsMs)} after they were fetched, so they
 * never expire while a new fetch is not allowed yet. A failed fetch keeps the keys already cached: with
 * {@code preserveStaleOnFailure} they stay in use as if they had just been fetched, otherwise only until they expire.
 * The next attempt waits for {@code minTimeBetweenRequestsMs}.
 *
 * @author <a href="mailto:rojeda@redhat.com">Raul Ojeda Robles</a>
 */
public class JwksCache {

    private final Map<URL, CacheEntry> entries = new LinkedHashMap<>();
    private final JwksConfig config;

    public JwksCache(JwksConfig config) {
        this.config = checkNotNullParam("config", config);
    }

    /**
     * Returns the {@link PublicKey} matching the given {@code kid} from the JWKS at {@code url},
     * fetching and caching as needed. Returns {@code null} if no matching key is found or if
     * {@code kid} is {@code null}. Callers wanting any available key regardless of kid should
     * use {@link #getAnyKey(URL)} instead. Equivalent to {@code getPublicKey(kid, url, false)}.
     *
     * @param kid the key ID to look up
     * @param url the JWKS endpoint URL
     * @return the matching public key, or null
     */
    public PublicKey getPublicKey(String kid, URL url) {
        return getPublicKey(kid, url, false);
    }

    /**
     * Returns the {@link PublicKey} matching the given {@code kid} from the JWKS at {@code url},
     * fetching and caching as needed. Returns {@code null} if no matching key is found or if
     * {@code kid} is {@code null}.
     *
     * @param kid the key ID to look up
     * @param url the JWKS endpoint URL
     * @param forceRefresh if {@code true}, bypasses the TTL/kid-presence freshness check and treats
     *                      the cache as always needing a refetch (the rate limiter
     *                      ({@code minTimeBetweenRequestsMs}) still applies).
     * @return the matching public key, or null
     */
    public PublicKey getPublicKey(String kid, URL url, boolean forceRefresh) {
        if (kid == null) {
            return null;
        }
        checkNotNullParam("url", url);
        return getKeys(url, kid, forceRefresh).get(kid);
    }

    /**
     * Returns any available {@link PublicKey} from the JWKS at {@code url}, or {@code null}
     * if no keys are cached after a fetch attempt. Because there is no kid to check,
     * refetch is triggered only when the cache TTL expires. Equivalent to
     * {@code getAnyKey(url, false)}.
     *
     * @param url the JWKS endpoint URL
     * @return any available public key, or null
     */
    public PublicKey getAnyKey(URL url) {
        return getAnyKey(url, false);
    }

    /**
     * Returns any available {@link PublicKey} from the JWKS at {@code url}, or {@code null}
     * if no keys are cached after a fetch attempt.
     *
     * @param url the JWKS endpoint URL
     * @param forceRefresh if {@code true}, bypasses the TTL freshness check and treats the cache as
     *                      always needing a refetch — but the rate limiter still applies, exactly as
     *                      in {@link #getPublicKey(String, URL, boolean)}
     * @return any available public key, or null
     */
    public PublicKey getAnyKey(URL url, boolean forceRefresh) {
        checkNotNullParam("url", url);
        Map.Entry<String, PublicKey> entry = firstEntry(getKeys(url, null, forceRefresh));
        return entry == null ? null : entry.getValue();
    }

    /**
     * Returns the kid and the {@link PublicKey} of the key {@link #getAnyKey(URL)} returns, or {@code null} if no
     * keys are cached after a fetch attempt. Use this when the kid has to travel with the key, for instance to be
     * declared in the header of a token encrypted with it. The kid is {@code null} when the JWK carries none.
     *
     * @param url the JWKS endpoint URL
     * @return the kid and public key of any available key, or null
     */
    public Map.Entry<String, PublicKey> getAnyEntry(URL url) {
        checkNotNullParam("url", url);
        return firstEntry(getKeys(url, null, false));
    }

    /**
     * Immediately re-fetches the JWKS from the given URL, bypassing rate limiting.
     * On success, the cache is updated atomically. On failure, stale keys are preserved.
     * If no cache entry exists for the URL, one is created.
     *
     * @param url the JWKS endpoint URL to reset
     */
    public void reset(URL url) {
        checkNotNullParam("url", url);

        CacheEntry cacheEntry = getOrCreateEntry(url);
        synchronized (cacheEntry) {
            fetchAndUpdate(cacheEntry, url);
        }
    }

    /**
     * Returns the keys to look up {@code kid} in (any key if {@code kid} is {@code null}), fetching them when needed
     * and allowed by the rate limiter.
     */
    private Map<String, PublicKey> getKeys(URL url, String kid, boolean forceRefresh) {
        CacheEntry cacheEntry = getOrCreateEntry(url);

        // ORDERING: Always prioritize an up-to-date map
        long fetchTimeMs = cacheEntry.fetchTimeMs;
        Map<String, PublicKey> keys = cacheEntry.keys;
        long now = System.currentTimeMillis();

        if (!forceRefresh && !needsRefetch(keys, kid, fetchTimeMs, now)) {
            return keys;
        }

        if (isRateLimited(cacheEntry.lastAttemptMs, now)) {
            log.jwksRateLimited(url, cacheEntry.lastAttemptMs);
            // may include keys from a fetch that just completed
            return usableKeys(cacheEntry, now);
        }

        synchronized (cacheEntry) {
            // another thread may have fetched while this one was waiting
            fetchTimeMs = cacheEntry.fetchTimeMs;
            keys = cacheEntry.keys;
            now = System.currentTimeMillis();

            if (!forceRefresh && !needsRefetch(keys, kid, fetchTimeMs, now)) {
                return keys;
            }
            if (isRateLimited(cacheEntry.lastAttemptMs, now)) {
                return usableKeys(cacheEntry, now);
            }

            fetchAndUpdate(cacheEntry, url);
            return usableKeys(cacheEntry, cacheEntry.lastAttemptMs);
        }
    }

    private CacheEntry getOrCreateEntry(URL url) {
        synchronized (entries) {
            // a cache shared across URLs keeps a single entry (null key), whatever the URL
            URL key = config.isSharedAcrossUrls() ? null : url;
            CacheEntry entry = entries.get(key);
            if (entry == null) {
                entry = new CacheEntry();
                entries.put(key, entry);
            }
            return entry;
        }
    }

    private boolean needsRefetch(Map<String, PublicKey> keys, String kid, long fetchTimeMs, long now) {
        if (fetchTimeMs == 0 || now - fetchTimeMs >= config.getCacheTtlMs()) {
            return true;
        }
        return kid != null && !keys.containsKey(kid);
    }

    private boolean isRateLimited(long lastAttemptMs, long now) {
        return lastAttemptMs > 0 && now - lastAttemptMs < config.getMinTimeBetweenRequestsMs();
    }

    /**
     * The cached keys, or none once they expired: keys are used until the later of their TTL and the minimum time
     * between requests, so that they never expire while a new fetch is not allowed yet.
     */
    private Map<String, PublicKey> usableKeys(CacheEntry cacheEntry, long now) {
        // ORDERING: Always prioritize an up-to-date map
        long fetchTimeMs = cacheEntry.fetchTimeMs;
        Map<String, PublicKey> keys = cacheEntry.keys;
        if (fetchTimeMs == 0) {
            return keys;
        }
        // never negative: with a negative TTL keys are refetched each time, but the fetched keys are used
        long lifetimeMs = Math.max(0, Math.max(config.getCacheTtlMs(), config.getMinTimeBetweenRequestsMs()));
        return now - fetchTimeMs <= lifetimeMs ? keys : Collections.emptyMap();
    }

    private void fetchAndUpdate(CacheEntry cacheEntry, URL url) {
        try {
            log.jwksFetchStarting(url);
            byte[] rawBytes = config.getFetcher().fetch(url);
            Map<String, PublicKey> newKeys = config.getKeySetParser().parse(rawBytes);

            // the time the fetch completed, so that requests that waited for it are rate limited
            long now = System.currentTimeMillis();
            // ORDERING: Always prioritize an up-to-date map
            cacheEntry.keys = Collections.unmodifiableMap(newKeys);
            cacheEntry.fetchTimeMs = now;
            cacheEntry.lastAttemptMs = now;
            log.jwksFetchSucceeded(url, newKeys.keySet());
        } catch (JwksException | IOException e) {
            log.jwksFetchFailed(url, e);
            long now = System.currentTimeMillis();
            if (config.isPreserveStaleOnFailure() && cacheEntry.fetchTimeMs != 0) {
                // the cached keys stay in use, as if they had just been fetched
                cacheEntry.fetchTimeMs = now;
            }
            // otherwise the cached keys stay in use only until they expire
            cacheEntry.lastAttemptMs = now;
        }
    }

    /**
     * The first key in the order the parser produced, which for the default parser is the one best suited to the
     * configured {@link JwksConfig#getPreferredAlgorithm() preferred algorithm}.
     */
    private static Map.Entry<String, PublicKey> firstEntry(Map<String, PublicKey> keys) {
        if (keys.isEmpty()) {
            return null;
        }
        Iterator<Map.Entry<String, PublicKey>> it = keys.entrySet().iterator();
        return it.next();
    }

    // ORDERING: Always prioritize an up-to-date map
    private static class CacheEntry {
        volatile Map<String, PublicKey> keys = Collections.emptyMap();
        /** When the cached keys were fetched, {@code 0} if never; drives the TTL. */
        volatile long fetchTimeMs = 0;
        /** When the last fetch attempt (successful or not) completed, {@code 0} if never; drives rate limiting. */
        volatile long lastAttemptMs = 0;
    }
}
