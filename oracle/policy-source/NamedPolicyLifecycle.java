package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.util.Properties;
import org.apache.ranger.authz.model.RangerAuthzRequest;

/** Force only the scheduling trigger; retrieval and authorization use the release plugin. */
public final class NamedPolicyLifecycle {
    private static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] args) throws Exception {
        String kind = args[0];
        Path fixtures = Path.of(args[1]);
        Path directory = Path.of("/oracle/resources/lifecycle-" + kind);
        Files.createDirectories(directory);
        for (String[] names : new String[][]{
                {"roles.json", "gpdb_dev_roles.json"}, {"users.json", "gpdb_dev_userstore.json"},
                {"tags.json", "worker_gpdb_dev_tag.json"}}) {
            Files.copy(fixtures.resolve(names[0]), directory.resolve(names[1]), StandardCopyOption.REPLACE_EXISTING);
        }
        String original = Files.readString(fixtures.resolve("policies.json"));
        Properties properties = new Properties();
        String prefix = "ranger.plugin.greenplum.";
        properties.setProperty(prefix + "policy.source.impl", "org.apache.ranger.admin.client." + kind + "PolicySource");
        properties.setProperty(prefix + "policy.source.local_folder.path", directory.toString());
        properties.setProperty(prefix + "policy.source.embedded_resource.path", "/" + directory.getFileName());
        properties.setProperty(prefix + "policy.cache.dir", Files.createTempDirectory("gp-named-cache").toString());
        properties.setProperty(prefix + "policy.pollIntervalMs", "3600000");
        ObjectNode request = (ObjectNode) JSON.readTree(JSON.readTree(Path.of(args[2]).toFile()).get("cases").get(0).get("body").asText());
        ObjectNode context = (ObjectNode) request.get("context");
        context.put("accessTime", 1781000000000L);
        context.putObject("additionalInfo");
        RangerAuthzPlugin plugin = null;
        try {
            for (var stage : JSON.readTree(Path.of(args[3]).toFile())) {
                Path file = directory.resolve(stage.get("file").asText());
                if (stage.has("version")) {
                    String text = original;
                    if (stage.path("revoke").asBoolean()) text = text.replace("\"res-user\"", "\"revoked-user\"");
                    ObjectNode policy = (ObjectNode) JSON.readTree(text);
                    policy.put("policyVersion", stage.get("version").asLong());
                    Files.write(file, JSON.writeValueAsBytes(policy));
                    Files.setLastModifiedTime(file, FileTime.fromMillis(stage.get("mtime").asLong()));
                } else {
                    Files.delete(file);
                }
                if (plugin == null) plugin = new RangerAuthzPlugin("greenplum", "gpdb_dev", "worker", properties);
                else plugin.getPlugin().refreshPoliciesAndTags();
                var result = plugin.authorize(JSON.treeToValue(request, RangerAuthzRequest.class), null);
                var observed = JSON.valueToTree(result);
                var expected = stage.get(kind);
                if (!expected.get(0).asText().equals(observed.path("decision").asText())
                        || expected.get(1).asLong() != observed.at("/permissions/select/access/policy/id").asLong()) {
                    throw new AssertionError(kind + " " + stage + " -> " + observed);
                }
                System.out.println(kind + " " + stage.get("name").asText() + " " + expected);
            }
        } finally {
            if (plugin != null) plugin.cleanup();
        }
    }
}
