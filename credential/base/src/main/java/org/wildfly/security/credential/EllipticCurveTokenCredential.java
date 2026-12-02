/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.credential;

import static org.wildfly.common.Assert.checkNotNullParam;

/**
 * A {@link Credential} that usually holds a Elliptic Curve security token.
 */
public final class EllipticCurveTokenCredential implements Credential {

    private final String token;

    /**
     * Construct a new instance.
     *
     * @param token the Elliptic Curve security token (must not be {@code null})
     */
    public EllipticCurveTokenCredential(String token) {
        this.token = checkNotNullParam("token", token);
    }

    /**
     * Get the Elliptic Curve security token.
     *
     * @return the Elliptic Curve security token
     */
    public String getToken() {
        return this.token;
    }

    public EllipticCurveTokenCredential clone() {
        return this;
    }

    public int hashCode() {
        return token.hashCode();
    }

    public boolean equals(final Object obj) {
        return obj instanceof EllipticCurveTokenCredential && token.equals(((EllipticCurveTokenCredential) obj).token);
    }
}
