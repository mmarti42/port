import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.ranger.audit.model.AuthzAuditEvent;
import org.apache.ranger.audit.provider.MiscUtil;
import org.apache.ranger.authz.embedded.RangerAuthzAuditHandler;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.model.RangerTag;
import org.apache.ranger.plugin.contextenricher.RangerTagForEval;
import org.apache.ranger.plugin.policyresourcematcher.RangerPolicyResourceMatcher.MatchType;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResult;

/** Reproduce the pinned KafkaAuditProvider value using the original Ranger handler and serializer. */
public class KafkaAuditOracle extends RangerAuthzAuditHandler {
    private static final ObjectMapper JSON = new ObjectMapper();

    private KafkaAuditOracle() { super("greenplum"); }

    private void check(RangerServiceDef def, String access, boolean audited, boolean unicode) {
        RangerAccessResourceImpl resource = new RangerAccessResourceImpl(Map.of(
            "database", "analytics", "schema", "public", "table", "orders"));
        resource.setServiceDef(def);
        RangerAccessRequestImpl req = new RangerAccessRequestImpl(resource, access, "alice",
            Collections.emptySet(), Collections.emptySet());
        req.setAccessTime(new Date(1738368000123L));
        req.setSessionId("sample-session");
        req.setClientType("psql");
        req.setClientIPAddress("127.0.0.1");
        req.setRequestData("SQL 'заказ' 🐈\n");
        req.setClusterName("");
        RangerAccessResult result = new RangerAccessResult(0, "gpdb_dev", def, req);
        if (unicode) {
            String mixed = "literal=\\ud800;replacement=\ufffd;hi=\ud800;lo=\udfff;question=?;pair=\ud83d\ude00";
            result.setZoneName(mixed);
            RangerTag tag = new RangerTag();
            tag.setType(mixed);
            RangerAccessRequestUtil.setRequestTagsInContext(req.getContext(), Set.of(new RangerTagForEval(tag, MatchType.SELF)));
        }
        result.setReason("upstream internal decision reason");
        result.setIsAllowed(access.equals("select"));
        result.setIsAccessDetermined(true);
        result.setPolicyId(101);
        result.setPolicyVersion(1L);
        result.setIsAudited(audited);
        processResult(result);
    }

    public static void main(String[] args) throws Exception {
        RangerServiceDef def = JSON.treeToValue(JSON.readTree(Path.of(args[0]).toFile()).get("serviceDef"),
            RangerServiceDef.class);
        def.setId(42L);
        ObjectNode expected = JSON.createObjectNode();
        for (String name : List.of("allow", "deny", "twoAllows", "allowThenDeny", "quiet", "unicode")) {
            KafkaAuditOracle handler = new KafkaAuditOracle();
            if (!name.equals("deny")) handler.check(def, "select", !name.equals("quiet"), name.equals("unicode"));
            if (name.equals("twoAllows")) handler.check(def, "select", true, false);
            if (name.equals("deny") || name.equals("allowThenDeny")) handler.check(def, "insert", true, false);
            List<AuthzAuditEvent> events = new ArrayList<>(handler.getAuditEvents());
            handler.close(); // the delivery pass assigns final sequence numbers
            var records = expected.putArray(name);
            for (AuthzAuditEvent event : events) {
                // Kafka StringSerializer defaults to String.getBytes(UTF_8).
                ObjectNode wire = (ObjectNode) JSON.readTree(MiscUtil.stringify(event).getBytes(StandardCharsets.UTF_8));
                String id = wire.required("id").asText();
                wire.put("id", "<uuid>" + id.substring(id.lastIndexOf('-')));
                wire.put("agentHost", "<hostname>");
                records.add(wire);
            }
        }
        Files.writeString(Path.of(args[1]), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(expected) + "\n");
    }
}
