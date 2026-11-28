package org.apache.ranger.authz.embedded;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.ranger.authz.model.RangerAuthzRequest;
import org.apache.ranger.authz.model.RangerResourcePermissionsRequest;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.util.RangerRoles;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.apache.ranger.plugin.util.ServiceTags;
import org.junit.Test;

import java.util.Date;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.Assert.*;
import static org.apache.ranger.authz.embedded.PermissionsOracle.*;

/** Observe the permissions API, typed ACLs and ordinary authorization on the same live evaluators. */
public class RoleResolutionOracle {
    private static final String service = "gpdb_dev";

    private static final class Validator extends RangerEmbeddedAuthorizer {
        Validator(Properties properties) { super(properties); }
        void prepare(RangerAuthzRequest r) throws Exception { validateRequest(r); }
        void prepare(RangerResourcePermissionsRequest r) throws Exception { validateRequest(r); }
    }

    private static JsonNode read(String file) throws Exception {
        return mapper.readTree(fixtures.resolve(file).toFile());
    }

    private static Set<String> names(JsonNode row, boolean expand, int number, String type) {
        if (type.equals("roles")) return expand ? Set.of() : (row.path("empty").asBoolean() ? Set.of("absent") : Set.of("absent","outer"));
        if (!expand || number == 0) return Set.of();
        return type.equals("users") ? Set.of("direct"+number,"user"+number) : Set.of("dept"+number,"team"+number);
    }

    private static Set<String> keys(JsonNode map) {
        Set<String> keys = new TreeSet<>();
        map.fieldNames().forEachRemaining(keys::add);
        return keys;
    }

    private static JsonNode authorize(RangerAuthzPlugin embedded, Validator validator, String db, int user) throws Exception {
        ObjectNode auth = mapper.createObjectNode();
        auth.putObject("user").put("name","user"+user);
        var access = auth.putObject("access");
        access.putObject("resource").put("name","database:"+db);
        access.putArray("permissions").add("select");
        auth.putObject("context").put("serviceName",service).put("accessTime",1738368000000L);
        var request = mapper.treeToValue(auth,RangerAuthzRequest.class);
        validator.prepare(request);
        return mapper.valueToTree(embedded.authorize(request,null));
    }

    @Test public void summariesFollowEvaluatorLifetime() throws Exception {
        var checks = read("acl/role-resolution-checks.json");
        for (boolean expand : new boolean[]{false,true}) {
            var config = new Properties();
            String disable = "ranger.plugin.greenplum.policyengine.option.disable.";
            config.setProperty(disable+"policy.refresher","true");
            config.setProperty(disable+"tag.retriever","true");
            if (expand) config.setProperty(disable+"role.resolution","false");
            config.setProperty("ranger.authz.service."+service+".servicetype","greenplum");
            var validator = new Validator(config);
            var embedded = new RangerAuthzPlugin("greenplum",service,"greenplum",config);
            try {
                var plugin = embedded.getPlugin();
                int current = 0;
                for (var stage : checks.path("stages")) {
                    if (stage.has("roles")) {
                        current = stage.get("roles").asInt();
                        var roles = gson.fromJson(checks.get("roles").toString().replace("#",""+current),RangerRoles.class);
                        roles.setRoleVersion((long)current);
                        plugin.setRoles(roles);
                    }
                    if (stage.has("policies")) {
                        boolean delta = stage.get("policies").asText().equals("delta");
                        var doc = read("acl/role-resolution-"+(delta?"delta":"policies")+".json");
                        var pol = gson.fromJson(doc.toString(), ServicePolicies.class);
                        if (delta) pol.setPolicies(null);
                        if (stage.has("version")) pol.setPolicyVersion(stage.get("version").asLong());
                        plugin.setPolicies(pol);
                        if (!delta) {
                            plugin.getTagEnricher().setServiceTags(gson.fromJson(read("evaluator-state/tags.json").toString(),ServiceTags.class));
                        }
                    }
                    if (current==1) assertEquals("ordinary authorization before first ACL","ALLOW",authorize(embedded,validator,"late",1).path("decision").asText());
                    for (var row : stage.path("checks")) {
                        String db = row.get("resource").asText(), trace = "expand="+expand+" roles="+current+" "+row;
                        var request = mapper.createObjectNode();
                        request.putObject("resource").put("name","database:"+db);
                        request.putObject("context").put("serviceName",service).put("accessTime",1738368000000L);
                        var permRequest = mapper.treeToValue(request,RangerResourcePermissionsRequest.class);
                        validator.prepare(permRequest);
                        JsonNode wire = mapper.valueToTree(embedded.getResourcePermissions(permRequest));
                        for (String type : new String[]{"users","groups","roles"}) {
                            var entries = wire.path(type);
                            assertEquals(trace+" permissions "+type,names(row,expand,row.path("access").asInt(),type),keys(entries));
                            entries.elements().forEachRemaining(perms -> {
                                assertEquals(Set.of("select"),keys(perms));
                                assertEquals(trace,"ALLOW",perms.at("/select/access/decision").asText());
                                assertEquals(trace,row.get("policy").asLong(),perms.at("/select/access/policy/id").asLong());
                                assertEquals(trace,row.get("version").asLong(),perms.at("/select/access/policy/version").asLong());
                            });
                        }
                        var raw = new RangerAccessRequestImpl();
                        raw.setResource(new RangerAccessResourceImpl(Map.of("database",db)));
                        raw.setAccessTime(new Date(1738368000000L));
                        var acl = plugin.getResourceACLs(raw);
                        assertEquals(trace,row.has("mask")?1:0,acl.getDataMasks().size());
                        assertEquals(trace,row.has("filter")?1:0,acl.getRowFilters().size());
                        for (var mask : acl.getDataMasks()) {
                            int n = row.get("mask").asInt();
                            assertEquals(trace,names(row,expand,n,"users"),mask.getUsers());
                            assertEquals(trace,names(row,expand,n,"groups"),mask.getGroups());
                            assertEquals(trace,names(row,expand,n,"roles"),mask.getRoles());
                            assertEquals(trace,"MASK_CUSTOM",mask.getMaskInfo().getDataMaskType());
                        }
                        for (var filter : acl.getRowFilters()) {
                            int n = row.get("filter").asInt();
                            assertEquals(trace,names(row,expand,n,"users"),filter.getUsers());
                            assertEquals(trace,names(row,expand,n,"groups"),filter.getGroups());
                            assertEquals(trace,names(row,expand,n,"roles"),filter.getRoles());
                            assertEquals(trace,"active",filter.getFilterInfo().getFilterExpr());
                        }
                        for (int candidate=1; candidate<=3; candidate++) {
                            JsonNode result = authorize(embedded,validator,db,candidate);
                            boolean allowed = !row.path("empty").asBoolean() && candidate==current;
                            String unmatched = checks.path("unmatchedDecisions").path(db).asText("DENY");
                            assertEquals(trace+" authorize user"+candidate,allowed?"ALLOW":unmatched,result.path("decision").asText());
                            assertEquals(trace,allowed && row.has("mask"),result.at("/permissions/select").has("dataMask"));
                            assertEquals(trace,allowed && row.has("filter"),result.at("/permissions/select").has("rowFilter"));
                        }
                    }
                }
            } finally { embedded.cleanup(); }
        }
    }
}
