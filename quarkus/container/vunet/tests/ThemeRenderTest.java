import freemarker.cache.ClassTemplateLoader;
import freemarker.cache.FileTemplateLoader;
import freemarker.cache.MultiTemplateLoader;
import freemarker.cache.TemplateLoader;
import freemarker.core.HTMLOutputFormat;
import freemarker.template.Configuration;
import freemarker.template.TemplateExceptionHandler;
import freemarker.template.TemplateMethodModelEx;

import java.io.File;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Map;

/**
 * Renders the pages of the vunet login theme that Keycloak shows without a client (end of a device sign-in,
 * error, entry of a device code) and with one. Needs the FreeMarker and keycloak-themes jars of the Keycloak
 * image (lib/lib/main), and a JDK. From the repository root:
 *
 *   javac -d /tmp/theme-test -cp "$FREEMARKER_JAR" tests/ThemeRenderTest.java
 *   java -cp "/tmp/theme-test:$FREEMARKER_JAR:$KEYCLOAK_THEMES_JAR" ThemeRenderTest theme
 */
public class ThemeRenderTest {
    private static final String LOGO = "https://app.test/logo.png";

    public static void main(String[] args) throws Exception {
        String theme = args[0];
        Configuration configuration = new Configuration(Configuration.VERSION_2_3_32);
        configuration.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[] {
                new FileTemplateLoader(new File(theme, "vunet/login")),
                new FileTemplateLoader(new File(theme, "keywind/login")),
                new ClassTemplateLoader(ThemeRenderTest.class.getClassLoader(), "theme/base/login")}));
        configuration.setDefaultEncoding("UTF-8");
        configuration.setOutputFormat(HTMLOutputFormat.INSTANCE);
        configuration.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
        configuration.setLogTemplateExceptions(false);

        int failed = 0;
        for (String page : new String[] {"info.ftl", "error.ftl", "login-oauth2-device-verify-user-code.ftl"}) {
            failed += check(configuration, page + " without a client", page, model(null), false);
        }
        failed += check(configuration, "info.ftl, client without a logo", "info.ftl", model(client(null)), false);
        failed += check(configuration, "info.ftl, client with a logo", "info.ftl", model(client(LOGO)), true);
        System.out.println(failed == 0 ? "passed" : failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    private static int check(Configuration configuration, String name, String page, Map<String, Object> model,
                             boolean logo) {
        try {
            StringWriter out = new StringWriter();
            configuration.getTemplate(page).process(model, out);
            String html = out.toString();
            if (!html.contains("vunet-logo.svg") || html.contains(LOGO) != logo) {
                System.out.println("FAIL " + name + ": not the expected page");
                return 1;
            }
            System.out.println("ok   " + name);
            return 0;
        } catch (Exception e) {
            System.out.println("FAIL " + name + ": " + e.getClass().getSimpleName() + ": "
                    + e.getMessage().split("\n")[0]);
            return 1;
        }
    }

    private static Map<String, Object> client(String logoUri) {
        Map<String, Object> attributes = new HashMap<>();
        if (logoUri != null) {
            attributes.put("logoUri", logoUri);
        }
        Map<String, Object> client = new HashMap<>();
        client.put("clientId", "app");
        client.put("attributes", attributes);
        return client;
    }

    /** What Keycloak hands to a page; without a client there is no "client" at all. */
    private static Map<String, Object> model(Map<String, Object> client) {
        TemplateMethodModelEx first = arguments -> String.valueOf(arguments.get(0));
        Map<String, Object> url = new HashMap<>();
        url.put("resourcesPath", "/resources");
        url.put("oauth2DeviceVerificationAction", "/device");
        Map<String, Object> realm = new HashMap<>();
        realm.put("displayNameHtml", "Realm");
        realm.put("internationalizationEnabled", false);
        Map<String, Object> message = new HashMap<>();
        message.put("type", "success");
        message.put("summary", "Device sign-in done");
        Map<String, Object> model = new HashMap<>();
        model.put("msg", first);
        model.put("advancedMsg", first);
        model.put("kcSanitize", first);
        model.put("url", url);
        model.put("realm", realm);
        model.put("message", message);
        model.put("properties", new HashMap<>());
        if (client != null) {
            model.put("client", client);
        }
        return model;
    }
}
