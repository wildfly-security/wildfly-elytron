/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.jose.jwks;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.wildfly.security.jose.jwk.JsonWebKeySetUtil.FOR_ENCRYPTION;
import static org.wildfly.security.jose.jwk.JsonWebKeySetUtil.FOR_SIGNATURE_VALIDATION;

import java.math.BigInteger;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Unit tests for {@link JwksCache}.
 *
 * @author <a href="mailto:rojeda@redhat.com">Raul Ojeda Robles</a>
 */
public class JwksCacheTest {

    private static KeyPair rsaKeyPair1;
    private static KeyPair rsaKeyPair2;
    private static KeyPair ecKeyPair;
    private static URL url1;
    private static URL url2;

    @BeforeClass
    public static void init() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        rsaKeyPair1 = rsaGen.generateKeyPair();
        rsaKeyPair2 = rsaGen.generateKeyPair();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        ecKeyPair = ecGen.generateKeyPair();

        url1 = new URL("http://localhost/jwks1");
        url2 = new URL("http://localhost/jwks2");
    }

    // ------------------------------------------------------------------ //
    //  needsRefetch truth table                                          //
    // ------------------------------------------------------------------ //

    @Test
    public void testFirstCallAlwaysFetches() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 200));

        PublicKey key = cache.getPublicKey("kid-1", url1);
        assertNotNull(key);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testAfterTtlExpiryRefetches() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair2, "sig"));
        AtomicReference<byte[]> response = new AtomicReference<>(response1);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 100, 0));

        PublicKey first = cache.getPublicKey("kid-1", url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);
        response.set(response2);

        PublicKey second = cache.getPublicKey("kid-1", url1);
        assertNotNull(second);
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testKidDependentWithinTtlKnownKidNoRefetch() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testKidDependentWithinTtlUnknownKidRefetches() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"),
                rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        AtomicReference<byte[]> response = new AtomicReference<>(response1);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        response.set(response2);
        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Rate limiting                                                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testRefetchSuppressedWithinRateLimit() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 100, 500));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);

        PublicKey stale = cache.getPublicKey("kid-1", url1);
        assertNotNull(stale);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testRefetchAllowedAfterRateLimitWindow() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 100, 200));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        Thread.sleep(250);

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testRateLimitAppliesToUnknownKidDependent() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 500));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        assertNull(cache.getPublicKey("kid-unknown", url1));
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Failure handling                                                   //
    // ------------------------------------------------------------------ //

    @Test
    public void testFirstFetchFailureReturnsNull() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            throw new JwksException("simulated failure");
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testFailurePreservesStaleCacheKeys() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 100, 0));

        PublicKey first = cache.getPublicKey("kid-1", url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);
        shouldFail.set(true);

        PublicKey afterFailure = cache.getPublicKey("kid-1", url1);
        assertNotNull(afterFailure);
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testMalformedJsonPreservesStaleCacheKeys() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] validResponse = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] malformed = "not json".getBytes(StandardCharsets.UTF_8);
        AtomicReference<byte[]> response = new AtomicReference<>(validResponse);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 100, 0));

        PublicKey first = cache.getPublicKey("kid-1", url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);
        response.set(malformed);

        PublicKey afterMalformed = cache.getPublicKey("kid-1", url1);
        assertNotNull(afterMalformed);
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testFailureReturnsNullWhenPreserveStaleDisabled() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(FOR_SIGNATURE_VALIDATION)
                .cacheTtlMs(100)
                .minTimeBetweenRequestsMs(0)
                .preserveStaleOnFailure(false)
                .build());

        PublicKey first = cache.getPublicKey("kid-1", url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);
        shouldFail.set(true);

        PublicKey afterFailure = cache.getPublicKey("kid-1", url1);
        assertNull(afterFailure);
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testFailureWithRateLimitReturnsNullForAllKids() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"),
                rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(FOR_SIGNATURE_VALIDATION)
                .cacheTtlMs(150)
                .minTimeBetweenRequestsMs(300)
                .preserveStaleOnFailure(false)
                .build());

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(1, fetchCount.get());

        Thread.sleep(300);
        shouldFail.set(true);

        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(2, fetchCount.get());

        // rate-limited blocks the fetch, returns null(map's empty)
        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());

        Thread.sleep(300);
        shouldFail.set(false);

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(3, fetchCount.get());
        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(3, fetchCount.get());
    }

    @Test
    public void testFailureWithNoRateLimitAttemptsFreshFetch() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"),
                rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(FOR_SIGNATURE_VALIDATION)
                .cacheTtlMs(200)
                .minTimeBetweenRequestsMs(0)
                .preserveStaleOnFailure(false)
                .build());

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(1, fetchCount.get());

        Thread.sleep(250);
        shouldFail.set(true);

        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(2, fetchCount.get());

        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(3, fetchCount.get());

        Thread.sleep(250);
        shouldFail.set(false);

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(4, fetchCount.get());
        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(4, fetchCount.get());
    }

    @Test
    public void testFailureAdvancesTimestampPreventsRetryStorm() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 200));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        shouldFail.set(true);
        Thread.sleep(250);

        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());

        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testMalformedIndividualKeyTreatedAsFetchFailureNotUncaughtException() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        // structurally valid JSON, but the one key in the document is missing "n".
        byte[] response = jwksBytes(rsaJwkJsonMissingModulus("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 200));

        // must return null (fetch treated as failed), not throw
        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());
        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testUnusableEntriesAreSkippedAndOtherKeysKept() throws Exception {
        String unsupportedCurve = ecJwkJson("kid-curve", ecKeyPair, "sig").replace("P-256", "secp256k1");
        byte[] response = jwksBytes(rsaJwkJsonMissingModulus("kid-bad", rsaKeyPair2, "sig"), unsupportedCurve,
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"), ecJwkJson("kid-ec", ecKeyPair, "sig"));
        JwksCache cache = new JwksCache(sigConfig(url -> response, 5000, 200));

        assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));
        assertEquals(ecKeyPair.getPublic(), cache.getPublicKey("kid-ec", url1));
        assertNull(cache.getPublicKey("kid-bad", url1));
        assertNull(cache.getPublicKey("kid-curve", url1));
    }

    @Test
    public void testUnknownJwkSetMembersAreIgnored() throws Exception {
        byte[] response = ("{\"keys\":[" + rsaJwkJson("kid-1", rsaKeyPair1, "sig") + "],\"unknown\":{\"member\":true}}")
                .getBytes(StandardCharsets.UTF_8);
        JwksCache cache = new JwksCache(sigConfig(url -> response, 5000, 200));

        assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));
    }

    @Test
    public void testDocumentWithoutKeysArrayIsAFetchFailure() throws Exception {
        AtomicReference<byte[]> response = new AtomicReference<>(jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig")));
        JwksCache cache = new JwksCache(sigConfig(url -> response.get(), 0, 0));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        for (String document : new String[] { "{}", "{\"keys\":{}}", "[]", "null" }) {
            response.set(document.getBytes(StandardCharsets.UTF_8));
            // the previous keys are kept
            assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));
        }
    }

    @Test
    public void testWithoutPreserveStaleFailedRefreshKeepsKeysUntilTheyExpire() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean shouldFail = new AtomicBoolean(false);
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (shouldFail.get()) {
                throw new JwksException("simulated failure");
            }
            return response;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder().fetcher(fetcher).keyFilter(FOR_SIGNATURE_VALIDATION)
                .cacheTtlMs(300).minTimeBetweenRequestsMs(0).preserveStaleOnFailure(false).build());

        assertNotNull(cache.getPublicKey("kid-1", url1));
        shouldFail.set(true);
        // an unknown kid triggers a refresh that fails: the cached keys are not discarded
        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());
        assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));

        Thread.sleep(400);
        // once expired, the keys are not used while the refresh fails
        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(3, fetchCount.get());
    }

    @Test
    public void testNegativeTtlRefetchesEachTimeAndUsesFetchedKeys() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, -1, 0));

        assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));
        assertEquals(rsaKeyPair1.getPublic(), cache.getPublicKey("kid-1", url1));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testRequestsWaitingForSlowFetchDoNotFetchAgain() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher slowFetcher = url -> {
            fetchCount.incrementAndGet();
            try {
                Thread.sleep(300); // slower than the minimum time between requests
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(slowFetcher, 60000, 100));

        CountDownLatch start = new CountDownLatch(1);
        Thread[] threads = new Thread[5];
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread(() -> {
                try {
                    start.await();
                    cache.getPublicKey("unknown", url1);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            threads[i].start();
        }
        start.countDown();
        for (Thread thread : threads) {
            thread.join(10000);
        }
        // the requests that waited for the first fetch do not start their own fetch
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  reset()                                                            //
    // ------------------------------------------------------------------ //

    @Test
    public void testResetFetchesImmediatelyBypassingRateLimit() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 5000));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        cache.reset(url1);
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testResetOnNeverFetchedUrlDoesNotThrow() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        cache.reset(url1);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testResetUpdatesKeysVisibleToSubsequentCall() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"),
                rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        AtomicReference<byte[]> response = new AtomicReference<>(response1);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 5000));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(1, fetchCount.get());

        response.set(response2);
        cache.reset(url1);
        assertEquals(2, fetchCount.get());

        assertNotNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  getAnyKey()                                                        //
    // ------------------------------------------------------------------ //

    @Test
    public void testGetAnyKeySingleKey() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        PublicKey key = cache.getAnyKey(url1);
        assertNotNull(key);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testGetAnyKeyMultipleKeysReturnsOne() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(
                rsaJwkJson("kid-1", rsaKeyPair1, "sig"),
                rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        PublicKey key = cache.getAnyKey(url1);
        assertNotNull(key);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testGetAnyKeyEmptyJwksReturnsNull() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes();
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNull(cache.getAnyKey(url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testGetAnyKeyRespectsRateLimiting() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 50, 10_000));

        PublicKey first = cache.getAnyKey(url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(100);

        PublicKey second = cache.getAnyKey(url1);
        assertNotNull(second);
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Multi-URL                                                          //
    // ------------------------------------------------------------------ //

    @Test
    public void testIndependentCachesPerUrl() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (url.equals(url1)) return response1;
            return response2;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 5000));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNull(cache.getPublicKey("kid-1", url2));
        assertNotNull(cache.getPublicKey("kid-2", url2));
        assertNull(cache.getPublicKey("kid-2", url1));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testFailureOnOneUrlDoesNotAffectOther() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            if (url.equals(url2)) {
                throw new JwksException("url2 down");
            }
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNull(cache.getPublicKey("kid-1", url2));
        assertEquals(2, fetchCount.get());

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testConcurrentSameUrlSingleFetch() throws Exception {
        CountDownLatch insideFetch = new CountDownLatch(1);
        CountDownLatch gate = new CountDownLatch(1);
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            insideFetch.countDown();
            try {
                gate.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new JwksException("interrupted", e);
            }
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        int threadCount = 4;
        Thread[] threads = new Thread[threadCount];
        PublicKey[] results = new PublicKey[threadCount];

        for (int i = 0; i < threadCount; i++) {
            final int idx = i;
            threads[i] = new Thread(() -> results[idx] = cache.getPublicKey("kid-1", url1));
            threads[i].start();
        }

        assertTrue("Timed out waiting for fetch to start",
                insideFetch.await(5, TimeUnit.SECONDS));
        Thread.sleep(50);
        gate.countDown();

        for (Thread t : threads) {
            t.join(5000);
        }

        assertEquals(1, fetchCount.get());
        for (int i = 0; i < threadCount; i++) {
            assertNotNull("Thread " + i + " got null", results[i]);
        }
    }


    // ------------------------------------------------------------------ //
    //  Key filtering                                                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testKeyFilterRejectsAllYieldsNoKeys() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(jwk -> false)
                .cacheTtlMs(5000)
                .minTimeBetweenRequestsMs(0)
                .build());

        assertNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testForSignatureValidationExcludesEncKeys() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-enc", rsaKeyPair1, "enc"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNull(cache.getPublicKey("kid-enc", url1));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testEcKeyP256ParsedCorrectly() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(ecJwkJson("kid-ec", ecKeyPair, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        PublicKey key = cache.getPublicKey("kid-ec", url1);
        assertNotNull(key);
        assertTrue(key instanceof ECPublicKey);
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Edge cases                                                         //
    // ------------------------------------------------------------------ //

    @Test
    public void testNullKidReturnsNullWithoutFetching() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNull(cache.getPublicKey(null, url1));
        assertEquals(0, fetchCount.get());
    }

    @Test
    public void testJwksKeyWithoutKidDoesNotThrow() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(
                rsaJwkJsonNoKid(rsaKeyPair1, "sig"),
                rsaJwkJson("kid-1", rsaKeyPair2, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        PublicKey key = cache.getPublicKey("kid-1", url1);
        assertNotNull(key);
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  forceRefresh                                                      //
    // ------------------------------------------------------------------ //

    @Test
    public void testForceRefreshBypassesValidTtl() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair2, "sig"));
        AtomicReference<byte[]> response = new AtomicReference<>(response1);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        // TTL is still valid (5000ms), but forceRefresh=true should fetch anyway
        response.set(response2);
        assertNotNull(cache.getPublicKey("kid-1", url1, true));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testForceRefreshStillRespectsRateLimit() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 10_000));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertEquals(1, fetchCount.get());

        PublicKey stale = cache.getPublicKey("kid-1", url1, true);
        assertNotNull(stale);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testForceRefreshOnColdCacheFetchesImmediately() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 10_000));

        assertNotNull(cache.getPublicKey("kid-1", url1, true));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testGetAnyKeyForceRefreshBypassesValidTtl() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response1 = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        byte[] response2 = jwksBytes(rsaJwkJson("kid-2", rsaKeyPair2, "sig"));
        AtomicReference<byte[]> response = new AtomicReference<>(response1);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response.get();
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 0));

        assertNotNull(cache.getAnyKey(url1));
        assertEquals(1, fetchCount.get());

        response.set(response2);
        assertNotNull(cache.getAnyKey(url1, true));
        assertEquals(2, fetchCount.get());
    }

    @Test
    public void testGetAnyKeyForceRefreshStillRespectsRateLimit() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 10_000));

        assertNotNull(cache.getAnyKey(url1));
        assertEquals(1, fetchCount.get());

        assertNotNull(cache.getAnyKey(url1, true));
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testTwoArgOverloadsAreEquivalentToForceRefreshFalse() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] response = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return response;
        };
        JwksCache cache = new JwksCache(sigConfig(fetcher, 5000, 10_000));

        assertNotNull(cache.getPublicKey("kid-1", url1));
        assertNotNull(cache.getPublicKey("kid-1", url1, false));
        assertNotNull(cache.getAnyKey(url1));
        assertNotNull(cache.getAnyKey(url1, false));
        assertEquals(1, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Pluggable JwksKeySetParser                                        //
    // ------------------------------------------------------------------ //

    @Test
    public void testCustomKeySetParserIsUsed() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return "irrelevant, the custom parser ignores this".getBytes(StandardCharsets.UTF_8);
        };
        JwksKeySetParser customParser = rawBytes -> {
            Map<String, PublicKey> result = new LinkedHashMap<>();
            result.put("only", rsaKeyPair1.getPublic());
            return result;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keySetParser(customParser)
                .cacheTtlMs(5000)
                .minTimeBetweenRequestsMs(0)
                .build());

        PublicKey key = cache.getAnyKey(url1);
        assertNotNull(key);
        assertEquals(rsaKeyPair1.getPublic(), key);
        assertEquals(1, fetchCount.get());
    }

    @Test
    public void testCustomKeySetParserExceptionTreatedAsFetchFailure() throws Exception {
        AtomicInteger fetchCount = new AtomicInteger();
        byte[] validResponse = jwksBytes(rsaJwkJson("kid-1", rsaKeyPair1, "sig"));
        AtomicBoolean parserShouldFail = new AtomicBoolean(false);
        JwksFetcher fetcher = url -> {
            fetchCount.incrementAndGet();
            return validResponse;
        };
        JwksKeySetParser flakyParser = rawBytes -> {
            if (parserShouldFail.get()) {
                throw new JwksException("simulated malformed content");
            }
            Map<String, PublicKey> result = new LinkedHashMap<>();
            result.put("kid-1", rsaKeyPair1.getPublic());
            return result;
        };
        JwksCache cache = new JwksCache(JwksConfig.builder()
                .fetcher(fetcher)
                .keySetParser(flakyParser)
                .cacheTtlMs(100)
                .minTimeBetweenRequestsMs(0)
                .preserveStaleOnFailure(true)
                .build());

        PublicKey first = cache.getPublicKey("kid-1", url1);
        assertNotNull(first);
        assertEquals(1, fetchCount.get());

        Thread.sleep(150);
        parserShouldFail.set(true);

        PublicKey afterParseFailure = cache.getPublicKey("kid-1", url1);
        assertNotNull(afterParseFailure);
        assertEquals(2, fetchCount.get());
    }

    // ------------------------------------------------------------------ //
    //  Preferred algorithm and getAnyEntry()                              //
    // ------------------------------------------------------------------ //

    @Test
    public void testPreferredAlgorithmWinsOverDocumentOrder() throws Exception {
        byte[] response = jwksBytes(
                rsaJwkJson("kid-oaep", rsaKeyPair1, "enc", "RSA-OAEP"),
                rsaJwkJson("kid-oaep-256", rsaKeyPair2, "enc", "RSA-OAEP-256"));

        assertEquals(rsaKeyPair2.getPublic(),
                new JwksCache(encConfig(url -> response, "RSA-OAEP-256")).getAnyKey(url1));
        assertEquals(rsaKeyPair1.getPublic(),
                new JwksCache(encConfig(url -> response, "RSA-OAEP")).getAnyKey(url1));
    }

    @Test
    public void testKeyWithoutAlgorithmPreferredOverMismatchedKey() throws Exception {
        byte[] response = jwksBytes(
                rsaJwkJson("kid-oaep", rsaKeyPair1, "enc", "RSA-OAEP"),
                rsaJwkJson("kid-any", rsaKeyPair2, "enc", null));
        JwksCache cache = new JwksCache(encConfig(url -> response, "RSA-OAEP-256"));

        assertEquals(rsaKeyPair2.getPublic(), cache.getAnyKey(url1));
    }

    @Test
    public void testPreferredAlgorithmFallsBackToAnyKeyWhenNoneMatches() throws Exception {
        byte[] response = jwksBytes(
                rsaJwkJson("kid-oaep", rsaKeyPair1, "enc", "RSA-OAEP"),
                rsaJwkJson("kid-oaep-2", rsaKeyPair2, "enc", "RSA-OAEP"));
        JwksCache cache = new JwksCache(encConfig(url -> response, "ECDH-ES"));

        assertEquals(rsaKeyPair1.getPublic(), cache.getAnyKey(url1));
    }

    @Test
    public void testWithoutPreferredAlgorithmKeysKeepDocumentOrder() throws Exception {
        byte[] response = jwksBytes(
                rsaJwkJson("kid-oaep", rsaKeyPair1, "enc", "RSA-OAEP"),
                rsaJwkJson("kid-oaep-256", rsaKeyPair2, "enc", "RSA-OAEP-256"));
        JwksCache cache = new JwksCache(encConfig(url -> response, null));

        assertEquals(rsaKeyPair1.getPublic(), cache.getAnyKey(url1));
    }

    @Test
    public void testGetAnyEntryReturnsKidOfTheSelectedKey() throws Exception {
        byte[] response = jwksBytes(
                rsaJwkJson("kid-oaep", rsaKeyPair1, "enc", "RSA-OAEP"),
                rsaJwkJson("kid-oaep-256", rsaKeyPair2, "enc", "RSA-OAEP-256"));
        JwksCache cache = new JwksCache(encConfig(url -> response, "RSA-OAEP-256"));

        Map.Entry<String, PublicKey> entry = cache.getAnyEntry(url1);
        assertNotNull(entry);
        assertEquals("kid-oaep-256", entry.getKey());
        assertEquals(rsaKeyPair2.getPublic(), entry.getValue());
    }

    @Test
    public void testGetAnyEntryEmptyJwksReturnsNull() throws Exception {
        JwksCache cache = new JwksCache(encConfig(url -> jwksBytes(), "RSA-OAEP-256"));

        assertNull(cache.getAnyEntry(url1));
    }

    // ------------------------------------------------------------------ //
    //  Test infrastructure                                                //
    // ------------------------------------------------------------------ //

    private static JwksConfig encConfig(JwksFetcher fetcher, String preferredAlgorithm) {
        return JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(FOR_ENCRYPTION)
                .preferredAlgorithm(preferredAlgorithm)
                .cacheTtlMs(5000)
                .minTimeBetweenRequestsMs(0)
                .build();
    }

    private static JwksConfig sigConfig(JwksFetcher fetcher, long ttlMs, long minTimeMs) {
        return JwksConfig.builder()
                .fetcher(fetcher)
                .keyFilter(FOR_SIGNATURE_VALIDATION)
                .cacheTtlMs(ttlMs)
                .minTimeBetweenRequestsMs(minTimeMs)
                .build();
    }

    private static byte[] jwksBytes(String... jwkJsonEntries) {
        String keys = String.join(",", jwkJsonEntries);
        return ("{\"keys\":[" + keys + "]}").getBytes(StandardCharsets.UTF_8);
    }

    private static String rsaJwkJson(String kid, KeyPair keyPair, String use) {
        return rsaJwkJson(kid, keyPair, use, null);
    }

    private static String rsaJwkJson(String kid, KeyPair keyPair, String use, String alg) {
        RSAPublicKey pub = (RSAPublicKey) keyPair.getPublic();
        return "{" +
                "\"kty\":\"RSA\"," +
                "\"kid\":\"" + kid + "\"," +
                "\"use\":\"" + use + "\"," +
                (alg == null ? "" : "\"alg\":\"" + alg + "\",") +
                "\"n\":\"" + base64urlUInt(pub.getModulus()) + "\"," +
                "\"e\":\"" + base64urlUInt(pub.getPublicExponent()) + "\"" +
                "}";
    }

    private static String rsaJwkJsonNoKid(KeyPair keyPair, String use) {
        RSAPublicKey pub = (RSAPublicKey) keyPair.getPublic();
        return "{" +
                "\"kty\":\"RSA\"," +
                "\"use\":\"" + use + "\"," +
                "\"n\":\"" + base64urlUInt(pub.getModulus()) + "\"," +
                "\"e\":\"" + base64urlUInt(pub.getPublicExponent()) + "\"" +
                "}";
    }

    // structurally valid JSON, but missing the required "n" (modulus) claim.
    private static String rsaJwkJsonMissingModulus(String kid, KeyPair keyPair, String use) {
        RSAPublicKey pub = (RSAPublicKey) keyPair.getPublic();
        return "{" +
                "\"kty\":\"RSA\"," +
                "\"kid\":\"" + kid + "\"," +
                "\"use\":\"" + use + "\"," +
                "\"e\":\"" + base64urlUInt(pub.getPublicExponent()) + "\"" +
                "}";
    }

    private static String ecJwkJson(String kid, KeyPair keyPair, String use) {
        ECPublicKey pub = (ECPublicKey) keyPair.getPublic();
        return "{" +
                "\"kty\":\"EC\"," +
                "\"kid\":\"" + kid + "\"," +
                "\"use\":\"" + use + "\"," +
                "\"crv\":\"P-256\"," +
                "\"x\":\"" + base64urlUInt(pub.getW().getAffineX()) + "\"," +
                "\"y\":\"" + base64urlUInt(pub.getW().getAffineY()) + "\"" +
                "}";
    }

    private static String base64urlUInt(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int start = 0;
        while (start < bytes.length && bytes[start] == 0) {
            start++;
        }
        if (start > 0 && start < bytes.length) {
            bytes = Arrays.copyOfRange(bytes, start, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
