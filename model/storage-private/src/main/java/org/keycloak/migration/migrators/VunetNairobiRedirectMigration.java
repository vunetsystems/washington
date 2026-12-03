package org.keycloak.migration.migrators;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.jboss.logging.Logger;
import org.keycloak.migration.ModelVersion;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Restricts redirect settings for the Nairobi client.
 *
 * Existing realms may still have "*" in their redirect settings because
 * realm.json is not re-imported during upgrades.
 *
 * This migration replaces "*" with safer settings:
 * - Redirect URIs: /vui/*
 * - Web origins: +
 * - Post-logout redirect URIs: removes *
 *
 * Runs whenever Keycloak migrates the database (any Keycloak version change,
 * e.g. an upgrade) and on realm import. Safe to run multiple times.
 * Only the Nairobi client is modified. Other configured entries are preserved,
 * including extra https://<hostname>/vui/* entries for users who open the UI
 * with a hostname other than Nairobi's root URL.
 *
 * Version 999.999.1 is intentional: it is above every real Keycloak version, so
 * this runs on every version change. Must stay last in DefaultMigrationManager.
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
    private static final String POST_LOGOUT_REDIRECT_URIS = "post.logout.redirect.uris";
    private static final String URI_SEPARATOR = "##";

    @Override
    public ModelVersion getVersion() {
        return VERSION;
    }

    @Override
    public void migrate(KeycloakSession session) {
        try {
            session.realms().getRealmsStream()
                    .filter(realm -> !"master".equals(realm.getName()))
                    .forEach(realm -> migrateRealm(session, realm));
        } catch (RuntimeException e) {
            LOG.error("Nairobi redirect migration failed; will retry on next Keycloak upgrade", e);
        }
    }

    @Override
    public void migrateImport(KeycloakSession session, RealmModel realm,
                              RealmRepresentation rep, boolean skipUserDependent) {
        migrateRealm(session, realm);
    }

    protected void migrateRealm(KeycloakSession session, RealmModel realm) {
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

        } catch (RuntimeException e) {
            LOG.errorf(e, "Nairobi redirect migration failed for realm '%s'; will retry on next Keycloak upgrade",
                    realm.getName());
        } finally {
            session.getContext().setRealm(previousRealm);
        }
    }

    private void restrictRedirectUris(RealmModel realm, ClientModel client) {
        if (client.getRedirectUris().contains(WILDCARD)) {
            client.removeRedirectUri(WILDCARD);
            client.addRedirectUri(REDIRECT_URI);

            LOG.infof("Realm '%s': replaced wildcard redirect URI for client '%s'",
                    realm.getName(), CLIENT_ID);
        }
    }

    private void restrictWebOrigins(RealmModel realm, ClientModel client) {
        if (client.getWebOrigins().contains(WILDCARD)) {
            client.removeWebOrigin(WILDCARD);
            client.addWebOrigin(WEB_ORIGIN);

            LOG.infof("Realm '%s': replaced wildcard web origin for client '%s'",
                    realm.getName(), CLIENT_ID);
        }
    }

    private void restrictPostLogoutRedirectUris(RealmModel realm, ClientModel client) {
        String value = client.getAttribute(POST_LOGOUT_REDIRECT_URIS);

        if (value == null) {
            return;
        }

        List<String> uris = Arrays.asList(value.split(URI_SEPARATOR));

        if (!uris.contains(WILDCARD)) {
            return;
        }

        String remaining = uris.stream()
                .filter(uri -> !WILDCARD.equals(uri) && !uri.isBlank())
                .collect(Collectors.joining(URI_SEPARATOR));

        if (remaining.isEmpty()) {
            client.removeAttribute(POST_LOGOUT_REDIRECT_URIS);
        } else {
            client.setAttribute(POST_LOGOUT_REDIRECT_URIS, remaining);
        }

        LOG.infof("Realm '%s': removed wildcard post-logout redirect URI for client '%s'",
                realm.getName(), CLIENT_ID);
    }
}
