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
package org.wildfly.security.evidence;

/**
 * A piece of evidence that is comprised of a bearer security token.
 *
 * @author <a href="mailto:psilva@redhat.com">Pedro Igor</a>
 */
public final class BearerTokenEvidence extends CommonTokenEvidence {

    /**
     * Construct a new instance.
     *
     * @param token the bearer security token (must not be {@code null})
     */
    public BearerTokenEvidence(String token) {
        super(token);
    }

    /**
     * Returns the JCA digital signature algorithm for the token's JOSE {@code alg} header value.
     *
     * Supported algorithms:
     *         RS256 >> "SHA256withRSA"
     *         RS384 >> "SHA384withRSA"
     *         RS512 >> "SHA512withRSA"
     *         ES256 >> "SHA256withECDSA"
     *         ES384 >> "SHA384withECDSA"
     *         ES512 >> "SHA512withECDSA"
     *
     * @param hashDesignator  the JOSE {@code alg} header value
     * @return the corresponding JCA signature algorithm; null when none found
     */
    @Override
    public String algorithmLookup (String hashDesignator) {
        switch (hashDesignator) {
            case "RS256":
                return "SHA256withRSA";
            case "RS384":
                return "SHA384withRSA";
            case "RS512":
                return "SHA512withRSA";
            case "ES256":
            case "ECDSA-SHA256":
                return "SHA256withECDSA";
            case "ES384":
            case "ECDSA-SHA384":
                return "SHA384withECDSA";
            case "ES512":
            case "ECDSA-SHA512":
                return "SHA512withECDSA";
            default:
                return null;
        }
    }
}
