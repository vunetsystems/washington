# check=skip=InvalidDefaultArgInFrom
# keycloak on the VuNet run profile vu-base-jvm, variant vu-base-jvm-identity (DVSECOPS-74, DVSECOPS-78): the
# Keycloak distribution of this fork with the VuNet extensions, theme and realm and the marauder plugin jars, on the
# profile's jlink Java 21 runtime (it replaces java-21-openjdk-headless on ubi10-micro), with one service layer: bash and
# the tools kc.sh runs (the start contract), the en_US locale for LANG, fontconfig and the DejaVu Sans fonts (the
# captcha images).
# Build context: quarkus/container/, as the release workflow builds it, holding the distribution tarball
# (quarkus/dist/target/keycloak-<version>.tar.gz) and the marauder release asset as marauder-plugins.tar.gz
# (.dockerignore lets only these and vunet/ in).
#
#   docker build --platform linux/amd64 \
#     --build-arg PROFILE_NAME=ghcr.io/vunetsystems/vu-base-jvm-identity:<version> --build-arg PROFILE_DIGEST=sha256:<digest> \
#     --build-arg TOOLS_IMAGE=ghcr.io/vunetsystems/vu-base-tools:<version>@sha256:<digest> \
#     --build-arg KEYCLOAK_VERSION=<version> --build-arg MARAUDER_VERSION=<tag> --build-arg MARAUDER_TARBALL=<asset name> \
#     --build-arg IMAGE_REVISION=$(git rev-parse HEAD) quarkus/container
#
# Without build arguments PROFILE_NAME, PROFILE_DIGEST and TOOLS_IMAGE are the published base images below. A build can
# name a local profile (the devtool flow washington-keycloak-fork passes vu-base-jvm-identity:<tag>, PROFILE_DIGEST empty).
#
# Started as before: the ENTRYPOINT vu-start.sh reads the secrets that come as files (<NAME>_FILE) and runs kc.sh
# with the chart's arguments (start-dev --import-realm); JAVA_OPTS_APPEND applies;
# JAVA_HOME is the profile's /opt/java. UID 1000, ports 8080, 8443 and 9000.
# offshore-ss · 2026-12-23 · DVSECOPS-74 S7.4: profile and tools pinned to the published vu-base-* 10.3-20261223; the release
# workflows pass neither (Prior: no default, the flow passed them).
# offshore-ss · 2026-12-31 · DVSECOPS-74 S7.4: the same image on release/3.2's Keycloak 26.8 line. Prior: the runtime was put
# together on ubi10-micro by ubi-null.sh with java-21-openjdk-headless. Why: the images of the bundle build on vu-base-*.
ARG PROFILE_NAME=ghcr.io/vunetsystems/vu-base-jvm-identity:10.3-20261223
ARG PROFILE_DIGEST=sha256:88fde78801037fae649985c8c7791df92895c82d50c4f9bc8b154ba4d2df94c9
ARG TOOLS_IMAGE=ghcr.io/vunetsystems/vu-base-tools:10.3-20261223@sha256:71339041807195cc98841536f287605af5126f65d16df2a641c0a1d88904042c
ARG UBI_BUILDER=registry.access.redhat.com/ubi10/ubi:10.3-1796092025@sha256:ac0dfc55048609de3659a310b79205c0252588a85e0e43cf5a39d4a59bee7a40

FROM ${PROFILE_NAME}${PROFILE_DIGEST:+@}${PROFILE_DIGEST} AS profile
FROM ${TOOLS_IMAGE} AS tools

# ── the server tree on the build machine's platform (no native code): the distribution, the VuNet policy
#    extensions jar and theme CSS (vunet/build.sh), the realm, the marauder plugins ──
FROM --platform=$BUILDPLATFORM ${UBI_BUILDER} AS dist
ARG BUILDARCH
RUN --mount=type=cache,target=/var/cache/dnf,id=ubi10-dnf-${BUILDARCH},sharing=locked \
    dnf -y --setopt=keepcache=True --setopt=install_weak_deps=False --nodocs install tar gzip zip findutils
WORKDIR /vunet
COPY vunet/ ./
RUN bash ./build.sh
ARG MARAUDER_VERSION
ARG MARAUDER_TARBALL
COPY keycloak-*.tar.gz /tmp/dist/
COPY marauder-plugins.tar.gz /tmp/marauder-plugins.tar.gz
RUN set -eu; \
    if [ -z "${MARAUDER_VERSION}" ] || [ "${MARAUDER_VERSION}" = "null" ]; then \
      echo "ERROR: MARAUDER_VERSION build-arg is missing or null" >&2; exit 1; fi; \
    if [ -z "${MARAUDER_TARBALL}" ] || [ "${MARAUDER_TARBALL}" = "null" ]; then \
      echo "ERROR: MARAUDER_TARBALL build-arg is missing or null" >&2; exit 1; fi; \
    test "$(ls /tmp/dist/keycloak-*.tar.gz | wc -l)" -eq 1 \
      || { echo "ERROR: exactly one keycloak-*.tar.gz is expected in the build context" >&2; exit 1; }; \
    mkdir -p /tmp/kc && tar -xzf /tmp/dist/keycloak-*.tar.gz -C /tmp/kc && mv /tmp/kc/keycloak-* /opt/keycloak; \
    echo "Extracting bundled Marauder asset: ${MARAUDER_TARBALL}"; \
    mkdir -p /vunet/plugins && tar -xzf /tmp/marauder-plugins.tar.gz -C /vunet/plugins; \
    mkdir -p /opt/keycloak/data/import; \
    cp /vunet/provisioning/realm.json /opt/keycloak/data/import/realm.json; \
    cp /vunet/scripts/vu-start.sh /opt/keycloak/bin/vu-start.sh; chmod 0755 /opt/keycloak/bin/vu-start.sh; \
    cp /vunet/dist/vsmaps-extensions.jar /opt/keycloak/providers/vsmaps-extensions.jar; \
    cp -r /vunet/plugins/. /opt/keycloak/providers/; \
    cp -r /vunet/theme/. /opt/keycloak/themes/; \
    rm -f /opt/keycloak/bin/*.bat /opt/keycloak/bin/federation-sssd-setup.sh; \
    chmod -R g+rwX /opt/keycloak; \
    rm -rf /tmp/dist /tmp/kc /tmp/marauder-plugins.tar.gz; \
    echo "=== providers ===" && ls -l /opt/keycloak/providers/

# ── the service layer on a copy of the profile: bash and the tools kc.sh runs (coreutils-single, findutils, grep,
#    sed: listed exceptions), glibc-langpack-en (LANG=en_US.UTF-8), fontconfig with the DejaVu Sans fonts (the
#    runtime's font manager loads libfontconfig to find a font for the captcha text; the RPM brings freetype,
#    harfbuzz, glib2 and the default sans fonts with it) ──
FROM ${UBI_BUILDER} AS layer
ARG SERVICE_RPMS="bash coreutils-single findutils grep sed glibc-langpack-en fontconfig dejavu-sans-fonts"
# Packages of vu-base-tools' not-needed list the image keeps: bash, coreutils-single, findutils, grep and sed (listed
# exceptions, see above) and the libraries the layer's programs link (named by the library check of service-layer.sh)
ARG KEEP_RPMS="bash coreutils-single findutils grep sed ncurses-libs pcre2 libacl libattr libcap libselinux p11-kit libtasn1"
COPY --from=tools /vu-tools/ /usr/local/bin/
COPY --from=profile / /rootfs
# PAM modules are not installed (libcap ships pam_cap.so, which links the PAM library the image has no use for);
# their packages stay in the rpm database. The layer installs without scriptlets, so the font cache the fontconfig
# RPM's scriptlet writes is built here, in the layer's own file system: the image's root is read-only in the chart,
# and without the cache fontconfig rescans the fonts and logs "No writable cache directories" at the first captcha.
# The cache records each font folder's time and an image layer keeps whole seconds: the folders get a whole-second
# time first, the same in the layer and in the file system fc-cache reads
RUN echo '%_netsharedpath /usr/lib64/security' > /etc/rpm/macros.vu-netshared \
 && service-layer.sh --keep "${KEEP_RPMS}" /rootfs /layer ${SERVICE_RPMS} \
 && t=$(date +%s) \
 && find /rootfs/usr/share/fonts /layer/usr/share/fonts -type d -exec touch -d "@$t" {} + \
 && chroot /rootfs /usr/bin/fc-cache --system-only \
 && mkdir -p /layer/usr/lib/fontconfig \
 && cp -a /rootfs/usr/lib/fontconfig/cache /layer/usr/lib/fontconfig/

# ── the Quarkus augmentation (kc.sh build) on the profile's Java with the layer, as the final image runs it ──
FROM profile AS augment
COPY --from=layer /layer/ /
COPY --from=dist --chown=1000:0 /opt/keycloak/ /opt/keycloak/
ENV LANG=en_US.UTF-8 \
    KC_RUN_IN_CONTAINER=true \
    KC_DB=postgres \
    KC_HEALTH_ENABLED=true
USER 1000:1000
RUN ["/opt/keycloak/bin/kc.sh", "build"]

# ── final: the profile, the layer, the augmented server tree; UID 1000, kc.sh through vu-start.sh ──
FROM profile
COPY --from=layer /layer/ /
COPY --from=augment --chown=1000:0 /opt/keycloak/ /opt/keycloak/
ENV LANG=en_US.UTF-8 \
    KC_RUN_IN_CONTAINER=true \
    KC_DB=postgres \
    KC_HEALTH_ENABLED=true
ARG PROFILE_NAME
ARG PROFILE_DIGEST
ARG KEYCLOAK_VERSION=
ARG MARAUDER_VERSION
ARG IMAGE_TITLE=keycloak
ARG IMAGE_DESCRIPTION="Keycloak Server Image: the VuNet Keycloak fork with the marauder plugins"
ARG IMAGE_REVISION=
ARG IMAGE_SOURCE=https://github.com/vunetsystems/washington
LABEL org.opencontainers.image.title="${IMAGE_TITLE}" \
      org.opencontainers.image.description="${IMAGE_DESCRIPTION}" \
      org.opencontainers.image.version="${KEYCLOAK_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.opencontainers.image.source="${IMAGE_SOURCE}" \
      org.opencontainers.image.vendor="VuNet Systems" \
      org.opencontainers.image.url="https://www.keycloak.org/" \
      org.opencontainers.image.documentation="https://www.keycloak.org/documentation" \
      org.opencontainers.image.base.name="${PROFILE_NAME}" \
      org.opencontainers.image.base.digest="${PROFILE_DIGEST}" \
      vunetsystems.marauder.version="${MARAUDER_VERSION}"
EXPOSE 8080 8443 9000
USER 1000:1000
# replaces the profile's java -version (and its CMD); the chart passes the arguments
ENTRYPOINT ["/opt/keycloak/bin/vu-start.sh"]
