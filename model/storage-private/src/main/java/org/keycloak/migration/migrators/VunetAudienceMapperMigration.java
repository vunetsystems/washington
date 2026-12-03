package org.keycloak.migration.migrators;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.migration.ModelVersion;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.RealmRepresentation;

/**
 * Adds missing audience mappers to the VuNet service clients.
 *
 * Existing realms may be missing these mappers because realm.json is not
 * re-imported during upgrades.
 *
 * Each client in CLIENTS must have two audiences: vusmartmaps and the client
 * itself. If an audience is already present (under any mapper name) it is
 * skipped; only missing ones are added. Existing mappers are never changed or
 * removed. Runs whenever Keycloak migrates the database (any Keycloak version
 * change, e.g. an upgrade) and on realm import. Safe to run multiple times.
 *
 * Version 999.999.0 is intentional: it is above every real Keycloak version, so
 * this runs on every version change. Must stay last in DefaultMigrationManager.
 */
public class VunetAudienceMapperMigration implements Migration {

    public static final ModelVersion VERSION = new ModelVersion("999.999.0");

    private static final Logger LOG = Logger.getLogger(VunetAudienceMapperMigration.class);

    private static final String PROTOCOL = "openid-connect";
    private static final String AUDIENCE_MAPPER = "oidc-audience-mapper";
    private static final String AUDIENCE_CONFIG = "included.client.audience";
    private static final String CUSTOM_AUDIENCE_CONFIG = "included.custom.audience";
    private static final String ACCESS_TOKEN_CLAIM = "access.token.claim";

    private static final String VUSMARTMAPS_AUDIENCE = "vusmartmaps";
    private static final String VUSMARTMAPS_MAPPER = "vusmartmaps-audience";
    private static final String SELF_MAPPER = "self-audience";

    // Clients that need the vusmartmaps and self audiences. Keep in sync with realm.json.
    private static final List<String> CLIENTS = List.of(
            "nairobi",
            "denver-orchestration",
            "orchestration-service",
            "omniagent-client");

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
            LOG.error("Audience mapper migration failed; will retry on next Keycloak upgrade", e);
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

            for (String clientId : CLIENTS) {
                ClientModel client = realm.getClientByClientId(clientId);
                if (client == null) {
                    continue;
                }

                addAudienceIfMissing(realm, client, VUSMARTMAPS_MAPPER, VUSMARTMAPS_AUDIENCE);
                addAudienceIfMissing(realm, client, SELF_MAPPER, clientId);
            }

        } catch (RuntimeException e) {
            LOG.errorf(e, "Audience mapper migration failed for realm '%s'; will retry on next Keycloak upgrade",
                    realm.getName());
        } finally {
            session.getContext().setRealm(previousRealm);
        }
    }

    private void addAudienceIfMissing(RealmModel realm, ClientModel client, String mapperName, String audience) {
        // Already present under any mapper name.
        if (hasAudience(client, audience)) {
            return;
        }

        // Name taken by a mapper with a different audience: leave it for a person to review.
        if (client.getProtocolMapperByName(PROTOCOL, mapperName) != null) {
            LOG.warnf("Realm '%s': client '%s' has mapper '%s' without audience '%s'; not changed",
                    realm.getName(), client.getClientId(), mapperName, audience);
            return;
        }

        client.addProtocolMapper(audienceMapper(mapperName, audience));

        LOG.infof("Realm '%s': added audience '%s' to client '%s'",
                realm.getName(), audience, client.getClientId());
    }

    // Same rules as AudienceProtocolMapper: the audience comes from included.client.audience,
    // falling back to included.custom.audience, and it reaches the access token only when
    // access.token.claim is "true".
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

        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setName(name);
        model.setProtocol(PROTOCOL);
        model.setProtocolMapper(AUDIENCE_MAPPER);
        model.setConfig(config);
        return model;
    }
}
