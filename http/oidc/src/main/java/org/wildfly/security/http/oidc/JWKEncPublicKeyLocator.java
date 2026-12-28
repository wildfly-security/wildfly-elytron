/*
 * JBoss, Home of Professional Open Source.
 * Copyright 2024 Red Hat, Inc., and individual contributors
 * as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

package org.wildfly.security.http.oidc;

import static org.wildfly.security.http.oidc.ElytronMessages.log;
import static org.wildfly.security.jose.jwk.JsonWebKeySetUtil.FOR_ENCRYPTION;

import java.net.MalformedURLException;
import java.net.URL;
import java.security.PublicKey;
import java.util.Map;

import org.wildfly.security.jose.jwks.JwksCache;
import org.wildfly.security.jose.jwks.JwksConfig;

/**
 * A public key locator that dynamically obtains the public key used for encryption
 * from an OpenID provider by sending a request to the provider's {@code jwks_uri}
 * when needed.
 *
 * <p>Among the provider's encryption keys, the one registered for the configured
 * {@code request-object-encryption-alg-value} is preferred, since a provider that registers one key per
 * algorithm cannot decrypt a token encrypted with the key of another algorithm.
 *
 * @author <a href="mailto:prpaul@redhat.com">Prarthona Paul</a>
 * */
class JWKEncPublicKeyLocator implements PublicKeyLocator {

    private volatile JwksCache jwksCache;

    @Override
    public PublicKey getPublicKey(String kid, OidcClientConfiguration config) {
        Map.Entry<String, PublicKey> entry = getPublicKeyEntry(config);
        return entry == null ? null : entry.getValue();
    }

    /**
     * The kid and public key to encrypt with, or {@code null} if the provider exposes no usable encryption key.
     * The kid is {@code null} when the chosen JWK carries none.
     *
     * @param config the OpenID Connect client configuration
     * @return the kid and public key to encrypt with, or null
     */
    Map.Entry<String, PublicKey> getPublicKeyEntry(OidcClientConfiguration config) {
        URL jwksUrl = resolveJwksUrl(config);
        if (jwksUrl == null) {
            return null;
        }
        return ensureInitialized(config).getAnyEntry(jwksUrl);
    }

    @Override
    public void reset(OidcClientConfiguration config) {
        URL jwksUrl = resolveJwksUrl(config);
        if (jwksUrl == null) {
            return;
        }
        ensureInitialized(config).reset(jwksUrl);
    }

    private JwksCache ensureInitialized(OidcClientConfiguration config) {
        JwksCache cache = jwksCache;
        if (cache == null) {
            synchronized (this) {
                cache = jwksCache;
                if (cache == null) {
                    cache = new JwksCache(JwksConfig.builder()
                            .fetcher(new ApacheHttpJwksFetcher(config.getClient(),
                                    Map.of("Accept", "application/json")))
                            .keyFilter(FOR_ENCRYPTION)
                            .preferredAlgorithm(config.getRequestObjectEncryptionAlgValue())
                            .cacheTtlMs(config.getPublicKeyCacheTtl() * 1000L)
                            .minTimeBetweenRequestsMs(config.getMinTimeBetweenJwksRequests() * 1000L)
                            .preserveStaleOnFailure(true)
                            .sharedAcrossUrls(true)
                            .build());
                    jwksCache = cache;
                }
            }
        }
        return cache;
    }

    private static URL resolveJwksUrl(OidcClientConfiguration config) {
        String jwksUrlString = config.getJwksUrl();
        if (jwksUrlString == null) {
            return null;
        }
        try {
            return new URL(jwksUrlString);
        } catch (MalformedURLException e) {
            log.invalidJwksUrl(jwksUrlString);
            return null;
        }
    }
}
