# Stability-level build

WildFly Elytron can be built with a reduced feature set that omits everything below the `DEFAULT`
stability level. This document explains why that build exists, how to run it, and how to mark code so
that it is left out.

## Why

- **WildFly (the community project)** ships the normal build, with every feature present.
- **JBoss EAP (the product)** compiles downstream code against the normal build, but ships jars built
  with `-Dstability.level=DEFAULT`, so that preview features are not present in the product.

WildFly has four stability levels: `DEFAULT`, `COMMUNITY`, `PREVIEW` and `EXPERIMENTAL`. Only the
`DEFAULT`-only case needs a separate build. The other three use the normal build.

## Building

```console
$ mvn clean install                           # normal build, every feature
$ mvn clean install -Dstability.level=DEFAULT # DEFAULT build, preview features removed
```

Any other value of `stability.level`, or none, gives the normal build. The support lives in the
`stability-default` profile of the root `pom.xml`, which every module inherits. Modules need no changes.

The DEFAULT build is for verifying and producing product jars. It is not for publishing to a community
release (see [What the DEFAULT build does not cover](#what-the-default-build-does-not-cover)).

CI runs the DEFAULT build as a separate job on pull requests.

## Marking code

Wrap the code to remove in a pair of line comments:

```java
// stability:preview begin
...
// stability:preview end
```

The comments are ordinary comments, so the normal build compiles the full file and an IDE shows all of
the code. At DEFAULT, every marked region is removed, including both marker lines.

Rules:

- Each marker must be on a line of its own, with only whitespace before it.
- Every `begin` needs a matching `end`. Regions must not be nested. An unbalanced or nested marker
  **fails the build** with `Unbalanced or nested stability markers in: ...`.
- Marker regions are only recognised in Java files under `src/main/java` and `src/test/java`.
- At DEFAULT the level named in the marker is not consulted: every region is removed. The name documents
  intent.

### Enum constants

A trailing comma before the `;` is legal Java, so the last constants can be marked like this:

```java
VERSION_1_7("urn:elytron:client:1.7", VERSION_1_6),
// stability:preview begin
VERSION_1_8_PREVIEW("urn:elytron:client:preview:1.8", VERSION_1_7),
// stability:preview end
;
```

Removing the constant removes the namespace from the parser's known namespaces. A configuration file
using it is then rejected as an unknown namespace, as it would be by an older release.

### Switch cases

```java
case "accept-ocsp-stapling": {
    ...
    break;
}
```

Wrap the whole `case` including its block. Mark any `case` labels that would otherwise fall through to
removed code.

### Methods

Include the javadoc and annotations inside the region, so that the generated API documentation does not
describe a method that is not there:

```java
// stability:preview begin
/**
 * Set whether to accept OCSP stapling.
 */
public Builder setAcceptOCSPStapling(boolean accept) { ... }
// stability:preview end
```

## When to use markers

Markers are only for **public API**, and for things that depend on it, such as a namespace, a schema or a
test. Everything else is gated at runtime by the team that owns the feature. The build is not trying to
find or prevent ungated features.

Private fields and branches that become unreachable once the public API is removed can stay. For example
the private `acceptOCSPStapling` field in `X509RevocationTrustManager` is dead at DEFAULT, because
nothing can set it.

### The binary-subset rule

EAP compiles against the normal jar and runs against the DEFAULT jar. The DEFAULT build must therefore
only **remove** things. It must never change a signature, a constant or a class hierarchy.

Removing something is safe only because nothing at DEFAULT calls it. If a marked region contains something
that code outside a marked region calls, that code must be gated at runtime.

## Resources, schemas and tests

- **Schemas:** `schema/*preview*.xsd` is deleted from `target/classes` at DEFAULT. Name preview schemas
  with `preview` in the file name.
- **Tests that call removed API:** wrap them in marker regions. The stripped test sources are what compile
  at DEFAULT.
- **Test fixtures:** XML cannot be stripped by the markers. Keep preview content in a separate fixture that
  only marked tests load. For example `ssl-authentication-preview-stapling-config.xml` is loaded only by
  stapling tests in `SSLAuthenticationTest`. Fixtures that merely sit unused on the test classpath are
  harmless.
- **XSD validation of fixtures:** `tests/base/pom.xml` validates `**/*-v1_8*.xml` against the preview
  schema through the property `stability.preview.xml.include`. The DEFAULT build sets that to a pattern
  that matches nothing. A new preview fixture that needs validating must use that property.

## What the DEFAULT build does

The `stability-default` profile:

1. Copies `src/main/java` and `src/test/java` to `target/stripped-sources/{main,test}` and removes the
   marked regions.
2. Compiles from the copies instead of the originals.
3. Deletes `schema/*preview*.xsd` from `target/classes`.
4. Skips the japicmp compatibility check. The DEFAULT build is a deliberate subset of a release, so
   a comparison is not meaningful.

Check a result with `javap` or by searching `target/classes`, not just by looking for `BUILD SUCCESS`.

## What the DEFAULT build does not cover

- **Aggregate javadoc is stripped.** It is built from the stripped copies:

  ```console
  $ mvn -Paggregate-javadoc -Dstability.level=DEFAULT -DskipTests javadoc:aggregate@api-javadoc
  ```

  The output is in `target/reports/apidocs`. A `{@link}` from unmarked javadoc to a removed member would
  not fail the build, because javadoc runs with `failOnError=false` and `doclint=none`. It would show as
  plain text.
- **Per-module `-sources` and javadoc jars** (the `central-release` profile) are built from the original
  sources, so they would still contain the marked code. That profile is for community releases, where
  nothing is stripped. Do not publish a DEFAULT build.
- **Checkstyle and other plugins** still read the original sources.
