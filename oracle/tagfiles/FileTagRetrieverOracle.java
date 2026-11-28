package org.apache.ranger.plugin.policyengine;

import org.apache.ranger.plugin.contextenricher.RangerFileBasedTagRetriever;
import org.apache.ranger.plugin.model.RangerServiceDef;
import org.apache.ranger.plugin.util.ServiceTags;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Exercises the release's actual retrieval and reinitialization code. */
final class FileTagRetrieverOracle {
    static void check() throws Exception {
        Path dir = Files.createTempDirectory("ranger-file-tags");
        Path path = dir.resolve("tags.json");
        Path numbered = dir.resolve("tags.json_0.json");
        try {
            Files.writeString(path, "{\"serviceName\":\"export-name\",\"tagVersion\":7}");
            Files.writeString(numbered, "{\"tagVersion\":99}");
            var retriever = new RangerFileBasedTagRetriever();
            retriever.setServiceName("gpdb_dev");
            retriever.setServiceDef(new RangerServiceDef());
            retriever.setAppId("greenplum");
            var options = Map.of("serviceTagsFileName", path.toString(), "tagFileCount", "2");
            retriever.init(options);
            ServiceTags first = retriever.retrieveTags(-1, 0);
            if (first == null || first.getTagVersion() != 7L || !"export-name".equals(first.getServiceName())) {
                throw new AssertionError("initial tag file");
            }
            Files.writeString(path, "{\"tagVersion\":8}");
            if (retriever.retrieveTags(7, 0) != null || retriever.retrieveTags(-1, 0) != null) {
                throw new AssertionError("unexpected update before reinitialization");
            }
            retriever.init(options);
            ServiceTags next = retriever.retrieveTags(7, 0);
            if (next == null || next.getTagVersion() != 8L) {
                throw new AssertionError("reinitialized tag file");
            }
            Files.delete(path);
            retriever.init(options);
            if (retriever.retrieveTags(-1, 0) != null) {
                throw new AssertionError("missing file returned a document");
            }
            System.out.println("PASS RangerFileBasedTagRetriever first poll, subsequent polls, reinitialization and missing file");
        } finally {
            Files.deleteIfExists(numbered);
            Files.deleteIfExists(path);
            Files.delete(dir);
        }
    }
}
