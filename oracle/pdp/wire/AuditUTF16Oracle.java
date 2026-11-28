package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Properties;
import org.apache.ranger.audit.destination.FileAuditDestination;
import org.apache.ranger.audit.model.AuthzAuditEvent;
import org.apache.ranger.audit.provider.MiscUtil;
import org.apache.ranger.authz.model.RangerAuthzRequest;

/** Captures the original audit event, MiscUtil JSON, and actual file delivery. */
public final class AuditUTF16Oracle {
    private static final class Capture extends RangerAuthzAuditHandler {
        Capture() { super("audit-probe"); }
        Collection<AuthzAuditEvent> events() { return getAuditEvents(); }
    }

    public static void main(String[] args) throws Exception {
        ObjectMapper json = new ObjectMapper();
        Path fixtures = Path.of(args[0]);
        Path output = Path.of(args[1]);
        Files.createDirectories(output);
        ObjectNode snapshot = (ObjectNode) json.readTree(fixtures.resolve("policies.json").toFile());
        snapshot.put("auditMode", "audit-all");
        String service = snapshot.path("serviceName").asText();
        Path resources = Files.createTempDirectory(Path.of("/oracle/resources"), "audit-utf16-");
        json.writeValue(resources.resolve(service + ".json").toFile(), snapshot);
        for (String suffix : new String[] {"_roles", "_tag", "_userstore"}) {
            Files.writeString(resources.resolve(service + suffix + ".json"), "null");
        }
        Properties config = new Properties();
        config.setProperty("ranger.authz.init.services", service);
        config.setProperty("ranger.authz.service." + service + ".servicetype", "greenplum");
        config.setProperty("ranger.authz.default.policy.source.impl", "org.apache.ranger.admin.client.EmbeddedResourcePolicySource");
        config.setProperty("ranger.authz.default.policy.source.embedded_resource.path", "/" + resources.getFileName());
        config.setProperty("ranger.authz.default.policy.cache.dir", Files.createTempDirectory("audit-cache-").toString());
        config.setProperty("ranger.authz.audit.is.enabled", "false");
        String[] names = {"x\ud800", "x\ud801", "x\udc00", "x\udfff", "x\ufffd", "x\ufffd\ufffd\ufffd", "x?", "x\ud83d\ude00", "x"};
        ArrayNode rows = json.createArrayNode();
        RangerEmbeddedAuthorizer authorizer = new RangerEmbeddedAuthorizer(config);
        try {
            authorizer.init();
            for (int i = 0; i < names.length; i++) {
                ObjectNode request = json.createObjectNode();
                request.putObject("user").put("name", names[i]);
                ObjectNode access = request.putObject("access");
                access.putObject("resource").put("name", "database:users0");
                access.putArray("permissions").add("select");
                request.putObject("context").put("serviceName", service).put("accessTime", 1738368000000L);
                Capture capture = new Capture();
                ObjectNode row = rows.addObject().put("case", i);
                row.set("request", request);
                row.set("result", json.valueToTree(authorizer.authorize(json.treeToValue(request, RangerAuthzRequest.class), capture)));
                if (capture.events().size() != 1) throw new AssertionError("expected one audit event, got " + capture.events().size());
                AuthzAuditEvent event = capture.events().iterator().next();
                row.set("eventUserUnits", json.valueToTree(units(event.getUser())));
                String serialized = MiscUtil.stringify(event);
                row.set("jsonStringUserUnits", json.valueToTree(units(json.readTree(serialized).path("reqUser").asText())));
                // Exercise the actual UTF-8 JDK console stream as a separate boundary.
                System.out.println("AUDIT_EVENT " + serialized);
                Path folder = Files.createTempDirectory("ranger-real-file-audit-");
                Properties fileConfig = new Properties();
                fileConfig.setProperty("audit.file.dir", folder.toString());
                fileConfig.setProperty("audit.file.filename.format", "events.jsonl");
                FileAuditDestination destination = new FileAuditDestination();
                destination.init(fileConfig, "audit.file");
                destination.start();
                boolean success = destination.log(List.of(event));
                destination.stop();
                byte[] bytes = Files.readAllBytes(folder.resolve("events.jsonl"));
                Files.write(output.resolve("file-" + i + ".jsonl"), bytes);
                row.put("fileLogSuccess", success);
                row.set("fileUserUnits", json.valueToTree(units(json.readTree(bytes).path("reqUser").asText())));
                row.set("fileEvent", json.readTree(bytes));
            }
        } finally {
            authorizer.close();
        }
        json.writerWithDefaultPrettyPrinter().writeValue(output.resolve("java-utf16.json").toFile(), rows);
        System.out.flush();
        JsonNode expected = json.readTree(Path.of(args[2]).toFile());
        List<JsonNode> console = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[3]))) {
            if (line.startsWith("AUDIT_EVENT ")) {
                console.add(json.readTree(line.substring("AUDIT_EVENT ".length())));
            }
        }
        if (rows.size() != expected.size() || console.size() != expected.size()) {
            throw new AssertionError("different case counts: events=" + rows.size() + ", stdout=" + console.size() + ", fixture=" + expected.size());
        }
        for (int i = 0; i < rows.size(); i++) {
            ObjectNode observed = ((ObjectNode) rows.get(i)).deepCopy();
            observed.remove("fileEvent"); // hostname, time, and the generated event UUID vary per invocation
            observed.set("stdoutUserUnits", json.valueToTree(units(console.get(i).required("reqUser").asText())));
            if (!json.readTree(observed.toString()).equals(expected.get(i))) {
                throw new AssertionError("UTF-16 audit case " + i + ": expected " + expected.get(i) + ", observed " + observed);
            }
        }
        System.err.println("AUDIT_UTF16 " + rows.size() + " matched authorizer/event/MiscUtil/file/stdout rows; charset=" + java.nio.charset.Charset.defaultCharset());
    }

    private static List<Integer> units(String value) {
        List<Integer> units = new ArrayList<>();
        value.chars().forEach(units::add);
        return units;
    }
}
