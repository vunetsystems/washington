package org.keycloak.migration.migrators;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.migration.ModelVersion;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Adds missing audience mappers to the VuNet service clients.
 *
 * Existing realms may be missing these mappers because realm.json is only
 * imported on a fresh install.
 *
 * Token introspection by a client fails when the client is not in the token's
 * audience. Each client in CLIENTS must have two audiences in its access tokens:
 * vusmartmaps and the client itself; each client in PUBLIC_CLIENTS needs only
 * vusmartmaps. If an audience is already present (under any mapper name) it is
 * skipped; only missing ones are added. Existing mappers are never changed or
 * removed.
 *
 * Keycloak runs this when the Keycloak version stored in the database differs
 * from the running image's version, and on realm import. Washington CI bumps the
 * Keycloak patch version on every release, so it runs on upgrades made through
 * that release process; an image built without the bump does not run it.
 * Safe to run multiple times. Errors are not caught here; they propagate to
 * Keycloak's migration transaction instead of being logged and ignored.
 *
 * Version 999.999.0 is intentional: it is above every real Keycloak version.
 * Must stay last in DefaultMigrationManager.
 */
public class VunetAudienceMapperMigration implements Migration {

    public static final ModelVersion VERSION = new ModelVersion("999.999.0");

    private static final Logger LOG = Logger.getLogger(VunetAudienceMapperMigration.class);

    private static final String PROTOCOL = "openid-connect";
    private static final String AUDIENCE_MAPPER = "oidc-audience-mapper";
    private static final String AUDIENCE_CONFIG = "included.client.audience";
    private static final String CUSTOM_AUDIENCE_CONFIG = "included.custom.audience";
    private static final String ACCESS_TOKEN_CLAIM = "access.token.claim";
    private static final String INTROSPECTION_TOKEN_CLAIM = "introspection.token.claim";

    private static final String VUSMARTMAPS_AUDIENCE = "vusmartmaps";
    private static final String VUSMARTMAPS_MAPPER = "vusmartmaps-audience";
    private static final String SELF_MAPPER = "self-audience";

    // Cairo and Denver introspect tokens using the vusmartmaps client, so clients whose
    // tokens reach them need the vusmartmaps audience. Keep both lists in sync with realm.json.

    // Confidential clients: vusmartmaps and their own client id, as configured in realm.json.
    // For vusmartmaps both audiences are the same, so only one mapper is added.
    private static final List<String> CLIENTS = List.of(
            "nairobi",
            "denver-orchestration",
            "orchestration-service",
            "omniagent-client",
            "vusmartmaps");

    // Public clients: vusmartmaps only. Keycloak does not allow public clients to call
    // token introspection, so they never need their own client id as an audience.
    private static final List<String> PUBLIC_CLIENTS = List.of(
            "seoul");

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

            for (String clientId : CLIENTS) {
                ClientModel client = realm.getClientByClientId(clientId);
                if (client == null) {
                    continue;
                }

                addAudienceIfMissing(realm, client, VUSMARTMAPS_MAPPER, VUSMARTMAPS_AUDIENCE);
                addAudienceIfMissing(realm, client, SELF_MAPPER, clientId);
            }

            for (String clientId : PUBLIC_CLIENTS) {
                ClientModel client = realm.getClientByClientId(clientId);
                if (client == null) {
                    continue;
                }

                addAudienceIfMissing(realm, client, VUSMARTMAPS_MAPPER, VUSMARTMAPS_AUDIENCE);
            }

        } finally {
            session.getContext().setRealm(previousRealm);
        }
    }

    private void addAudienceIfMissing(RealmModel realm, ClientModel client, String mapperName, String audience) {
        // Already present under any mapper name.
        if (hasAudience(client, audience)) {
            return;
        }

        // Name taken by a mapper with a different audience: leave it for a person to fix.
        if (client.getProtocolMapperByName(PROTOCOL, mapperName) != null) {
            LOG.errorf("Realm '%s': client '%s' has mapper '%s' without audience '%s'; not changed. "
                            + "The audience was not added, so token introspection for this client "
                            + "may fail until the mapper is fixed.",
                    realm.getName(), client.getClientId(), mapperName, audience);
            return;
        }

        client.addProtocolMapper(audienceMapper(mapperName, audience));

        LOG.infof("Realm '%s': added audience '%s' to client '%s'",
                realm.getName(), audience, client.getClientId());
    }

    // Same rules as AudienceProtocolMapper: the audience comes from included.client.audience,
    // falling back to included.custom.audience, and it reaches the access token only when
    // access.token.claim is "true". The introspection audience check reads the access token;
    // introspection.token.claim only controls what the introspection response shows.
    // Only the client's own mappers are checked, not mappers in client scopes.
    private static boolean hasAudience(ClientModel client, String audience) {
        return client.getProtocolMappersStream()
                .filter(m -> AUDIENCE_MAPPER.equals(m.getProtocolMapper()) && m.getConfig() != null)
                .filter(m -> "true".equals(m.getConfig().get(ACCESS_TOKEN_CLAIM)))
                .anyMatch(m -> {
                    String value = m.getConfig().get(AUDIENCE_CONFIG);
                    if (value == null) {
                        value = m.getConfig().get(CUSTOM_AUDIENCE_CONFIG);
                    }
                    return audience.equals(value);
                });
    }

    private static ProtocolMapperModel audienceMapper(String name, String audience) {
        Map<String, String> config = new HashMap<>();
        config.put(AUDIENCE_CONFIG, audience);
        config.put("id.token.claim", "false");
        config.put(ACCESS_TOKEN_CLAIM, "true");
        config.put(INTROSPECTION_TOKEN_CLAIM, "true");

        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setName(name);
        model.setProtocol(PROTOCOL);
        model.setProtocolMapper(AUDIENCE_MAPPER);
        model.setConfig(config);
        return model;
    }
}
