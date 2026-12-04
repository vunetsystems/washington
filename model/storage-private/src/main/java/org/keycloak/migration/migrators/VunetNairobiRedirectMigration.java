package org.keycloak.migration.migrators;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.migration.ModelVersion;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCConfigAttributes;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Restricts redirect settings for the Nairobi client.
 *
 * Existing realms may still have open wildcards in their redirect settings
 * because realm.json is only imported on a fresh install.
 *
 * This migration replaces open wildcards with safer settings:
 * - Redirect URIs: open wildcards (*, https://*, http://*, ...) are replaced by /vui/*
 * - Web origins: * is replaced by +
 * - Post-logout redirect URIs: open wildcards are removed
 *
 * Only the Nairobi client is modified. Other configured entries are preserved,
 * for example extra https://<hostname>/vui/* entries. The client has no root URL,
 * so /vui/* resolves against the host the browser used to reach Keycloak.
 *
 * Keycloak runs this when the Keycloak version stored in the database differs
 * from the running image's version, and on realm import. Washington CI bumps the
 * Keycloak patch version on every release, so it runs on upgrades made through
 * that release process; an image built without the bump does not run it.
 * Safe to run multiple times. Errors are not caught here; they propagate to
 * Keycloak's migration transaction instead of being logged and ignored.
 *
 * Version 999.999.1 is intentional: it is above every real Keycloak version.
 * Must stay last in DefaultMigrationManager.
 *
 * Nairobi must send an absolute post_logout_redirect_uri, such as
 * https://<host>/vui/public/views/logout.html.
 */
public class VunetNairobiRedirectMigration implements Migration {

    public static final ModelVersion VERSION = new ModelVersion("999.999.1");

    private static final Logger LOG = Logger.getLogger(VunetNairobiRedirectMigration.class);

    private static final String CLIENT_ID = "nairobi";
    private static final String WILDCARD = "*";
    private static final String REDIRECT_URI = "/vui/*";
    private static final String WEB_ORIGIN = "+";

    @Override
    public ModelVersion getVersion() {
        return VERSION;
    }

    @Override
    public void migrate(KeycloakSession session) {
        session.realms().getRealmsStream().forEach(realm -> migrateRealm(session, realm));
    }

    @Override
    public void migrateImport(KeycloakSession session, RealmModel realm,
                              RealmRepresentation rep, boolean skipUserDependent) {
        migrateRealm(session, realm);
    }

    protected void migrateRealm(KeycloakSession session, RealmModel realm) {
        if (Config.getAdminRealm().equals(realm.getName())) {
            return;
        }

        RealmModel previousRealm = session.getContext().getRealm();

        try {
            session.getContext().setRealm(realm);

            ClientModel client = realm.getClientByClientId(CLIENT_ID);
            if (client == null) {
                return;
            }

            restrictRedirectUris(realm, client);
            restrictWebOrigins(realm, client);
            restrictPostLogoutRedirectUris(realm, client);

        } finally {
            session.getContext().setRealm(previousRealm);
        }
    }

    private void restrictRedirectUris(RealmModel realm, ClientModel client) {
        List<String> open = client.getRedirectUris().stream()
                .filter(VunetNairobiRedirectMigration::isOpenWildcard)
                .collect(Collectors.toList());

        if (open.isEmpty()) {
            return;
        }

        open.forEach(client::removeRedirectUri);
        client.addRedirectUri(REDIRECT_URI);

        LOG.infof("Realm '%s': replaced open redirect URIs %s with '%s' for client '%s'",
                realm.getName(), open, REDIRECT_URI, CLIENT_ID);
    }

    // Web origins are compared exactly, so only "*" allows every origin.
    // "+" allows the origins of the configured redirect URIs.
    private void restrictWebOrigins(RealmModel realm, ClientModel client) {
        if (client.getWebOrigins().contains(WILDCARD)) {
            client.removeWebOrigin(WILDCARD);
            client.addWebOrigin(WEB_ORIGIN);

            LOG.infof("Realm '%s': replaced wildcard web origin with '%s' for client '%s'",
                    realm.getName(), WEB_ORIGIN, CLIENT_ID);
        }
    }

    // Post-logout redirect URIs replace the redirect URIs for logout when set.
    // When this leaves none, logout falls back to the redirect URIs (/vui/*).
    private void restrictPostLogoutRedirectUris(RealmModel realm, ClientModel client) {
        String value = client.getAttribute(OIDCConfigAttributes.POST_LOGOUT_REDIRECT_URIS);

        if (value == null) {
            return;
        }

        // Split the same way Keycloak does (spaces around "##" are ignored).
        List<String> uris = Arrays.asList(Constants.CFG_DELIMITER_PATTERN.split(value.trim()));

        if (uris.stream().noneMatch(VunetNairobiRedirectMigration::isOpenWildcard)) {
            return;
        }

        String remaining = uris.stream()
                .filter(uri -> !isOpenWildcard(uri) && !uri.isBlank())
                .collect(Collectors.joining(Constants.CFG_DELIMITER));

        if (remaining.isEmpty()) {
            client.removeAttribute(OIDCConfigAttributes.POST_LOGOUT_REDIRECT_URIS);
        } else {
            client.setAttribute(OIDCConfigAttributes.POST_LOGOUT_REDIRECT_URIS, remaining);
        }

        LOG.infof("Realm '%s': removed open post-logout redirect URIs for client '%s'",
                realm.getName(), CLIENT_ID);
    }

    // Keycloak treats a trailing "*" as "any URL starting with the rest". The entry
    // allows any site when the rest does not yet name a host, for example "*",
    // "https://*", "http://*" or "https:*". The check ignores case; Keycloak's own
    // matching does not, so this may also remove entries that never matched anything.
    static boolean isOpenWildcard(String uri) {
        if (uri == null || !uri.endsWith(WILDCARD)) {
            return false;
        }
        String prefix = uri.substring(0, uri.length() - 1).toLowerCase(Locale.ROOT);
        return "https://".startsWith(prefix) || "http://".startsWith(prefix);
    }
}
