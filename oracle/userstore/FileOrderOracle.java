package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.apache.ranger.authorization.utils.JsonUtils;
import org.apache.ranger.plugin.contextenricher.externalretrievers.GetFromDataFile;
import org.apache.ranger.plugin.contextenricher.externalretrievers.RangerMultiSourceUserStoreRetriever;
import org.apache.ranger.plugin.util.RangerUserStore;
import org.apache.ranger.plugin.util.RangerUserStoreUtil;

public final class FileOrderOracle {
    private static final ObjectMapper JSON = new ObjectMapper();

    @org.junit.Test public void sourceAndCacheOrder() throws Exception {
        Path cases = Path.of("/fixtures/userstore/file-order.json");
        var observed = Files.createTempFile("file-order-observed", ".json");
        main(new String[]{cases.toString(), observed.toString()});
        org.junit.Assert.assertEquals(JSON.readTree(cases.resolveSibling("file-order-expected.json").toFile()), JSON.readTree(observed.toFile()));
    }

    public static void main(String[] args) throws Exception {
        var fixture = JSON.readTree(Path.of(args[0]).toFile());
        var rows = JSON.createArrayNode();
        Path root = Files.createTempDirectory("file-user-order");
        for (var test : fixture.path("cases")) {
            ObjectNode row = rows.addObject().put("name", test.path("name").asText());
            ArrayNode files = row.putArray("fileUsers");
            Map<String, String> options = new LinkedHashMap<>();
            for (JsonNode body : test.path("files")) {
                int i = options.size();
                Path path = root.resolve("users-" + i + ".properties");
                Files.writeString(path, body.asText(), StandardCharsets.ISO_8859_1);
                files.add(JSON.valueToTree(new GetFromDataFile().getFromDataFile(path.toString(), "_emailAddress").keySet()));
                options.put("retriever_" + i + "_api", "attrName=_emailAddress,dataFile=" + path);
            }
            for (boolean dedup : List.of(false, true)) {
                var retriever = new RangerMultiSourceUserStoreRetriever();
                retriever.init(options);
                RangerUserStore store = retriever.retrieveUserStoreInfo(-1, 0);
                if (dedup) store.dedupStrings();
                row.set("live" + dedup, observation(store));
                StringWriter cache = new StringWriter();
                JsonUtils.objectToWriter(cache, store);
                RangerUserStore restored = JsonUtils.jsonToObject(new StringReader(cache.toString()), RangerUserStore.class);
                if (dedup) restored.dedupStrings();
                row.set("cache" + dedup, observation(restored));
            }
        }
        JSON.writeValue(Path.of(args[1]).toFile(), rows);
        System.out.println("FILE_ORDER_OBSERVATIONS " + rows.size());
    }

    private static ObjectNode observation(RangerUserStore store) {
        var node = JSON.createObjectNode();
        node.set("users", JSON.valueToTree(store.getUserAttrMapping().keySet()));
        var aliases = node.putObject("aliases");
        var util = new RangerUserStoreUtil(store);
        store.getUserAttrMapping().forEach((user, attrs) -> {
            String email = attrs.get("_emailAddress");
            if (email != null && !email.isBlank()) aliases.put(email, util.getUserNameFromEmail(email));
        });
        return node;
    }
}
