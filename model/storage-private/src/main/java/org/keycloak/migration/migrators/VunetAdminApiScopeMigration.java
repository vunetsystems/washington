package org.keycloak.migration.migrators;

import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.migration.MigrationProvider;
import org.keycloak.migration.ModelVersion;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Gives the VuNet clients that call the Keycloak Admin REST API the kc-admin-api client scope.
 *
 * Since Keycloak 26.8.2 the Admin REST API rejects (401) access tokens that lack the
 * kc-admin-api scope and its Admin API audience. Upstream MigrateTo26_8_2 adds the scope only
 * to admin-cli and security-admin-console.
 *
 * vusmartmaps is the only VuNet service account with Admin API rights (realm-management
 * realm-admin): Cairo and Denver use it for users, groups, LDAP and authorization calls.
 * Other service accounts only send their tokens to VuNet services, so they are left alone.
 *
 * The scope is added as a default scope, so client_credentials tokens carry it without asking.
 * If the client already has it (default or optional) nothing changes. If the realm has no
 * kc-admin-api scope yet, it is created the same way upstream creates it.
 *
 * Runs on upgrade and on realm import, like the other VuNet migrations. Safe to run multiple
 * times. Version 999.999.2 is intentional: it is above every real Keycloak version.
 * Must stay last in DefaultMigrationManager, after MigrateTo26_8_2.
 */
public class VunetAdminApiScopeMigration implements Migration {

    public static final ModelVersion VERSION = new ModelVersion("999.999.2");

    private static final Logger LOG = Logger.getLogger(VunetAdminApiScopeMigration.class);

    private static final List<String> CLIENTS = List.of("vusmartmaps");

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

        List<ClientModel> clients = CLIENTS.stream()
                .map(realm::getClientByClientId)
                .filter(client -> client != null && !hasAdminApiScope(client))
                .toList();
        if (clients.isEmpty()) {
            return;
        }

        ClientScopeModel scope = session.getProvider(MigrationProvider.class).addOIDCAdminApiClientScope(realm);
        if (scope == null) {
            LOG.errorf("Realm '%s': client scope '%s' could not be created; Admin API calls by %s will fail with 401.",
                    realm.getName(), Constants.KEYCLOAK_ADMIN_API_SCOPE, CLIENTS);
            return;
        }

        for (ClientModel client : clients) {
            client.addClientScope(scope, true);
            LOG.infof("Realm '%s': added client scope '%s' to client '%s'",
                    realm.getName(), Constants.KEYCLOAK_ADMIN_API_SCOPE, client.getClientId());
        }
    }

    private static boolean hasAdminApiScope(ClientModel client) {
        return client.getClientScopes(true).containsKey(Constants.KEYCLOAK_ADMIN_API_SCOPE)
                || client.getClientScopes(false).containsKey(Constants.KEYCLOAK_ADMIN_API_SCOPE);
    }
}
