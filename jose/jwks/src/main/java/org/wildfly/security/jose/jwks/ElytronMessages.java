/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.wildfly.security.jose.jwks;

import static org.jboss.logging.Logger.Level.DEBUG;
import static org.jboss.logging.Logger.Level.TRACE;
import static org.jboss.logging.Logger.Level.WARN;

import java.net.URL;
import java.util.Set;

import org.jboss.logging.BasicLogger;
import org.jboss.logging.Logger;
import org.jboss.logging.annotations.Cause;
import org.jboss.logging.annotations.LogMessage;
import org.jboss.logging.annotations.Message;
import org.jboss.logging.annotations.MessageLogger;
import org.jboss.logging.annotations.ValidIdRange;
import org.jboss.logging.annotations.ValidIdRanges;


/**
 * Log messages and exceptions for Elytron.
 *
 * @author <a href="mailto:darran.lofthouse@jboss.com">Darran Lofthouse</a>
 */
@MessageLogger(projectCode = "ELY", length = 5)
@ValidIdRanges({
        @ValidIdRange(min = 29000, max = 29999)
})
interface ElytronMessages extends BasicLogger {

    ElytronMessages log = Logger.getMessageLogger(ElytronMessages.class, "org.wildfly.security.jose.jwks");

    @LogMessage(level = DEBUG)
    @Message(id = 29000, value = "JWKS fetch rate-limited for URL '%s' (last fetch at %d ms)")
    void jwksRateLimited(URL url, long lastFetchTimeMs);

    @LogMessage(level = WARN)
    @Message(id = 29001, value = "Failed to fetch JWKS from URL '%s'")
    void jwksFetchFailed(URL url, @Cause Throwable cause);

    @LogMessage(level = TRACE)
    @Message(id = 29002, value = "Sending request to retrieve JWKS from URL '%s'")
    void jwksFetchStarting(URL url);

    @LogMessage(level = DEBUG)
    @Message(id = 29003, value = "JWKS successfully retrieved from URL '%s'. Kids: %s")
    void jwksFetchSucceeded(URL url, Set<String> kids);

    @LogMessage(level = DEBUG)
    @Message(id = 29004, value = "Ignoring JWK with kid '%s' that cannot be used")
    void jwkIgnored(String kid, @Cause Throwable cause);

    @Message(id = 29005, value = "Malformed JWKS content")
    JwksException malformedJwksContent(@Cause Throwable cause);

    @Message(id = 29006, value = "Malformed JWKS content: no \"keys\" array")
    JwksException malformedJwksContentNoKeysArray();

}
