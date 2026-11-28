package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.lang3.StringUtils;
import org.apache.hadoop.security.authentication.util.KerberosName;
import org.junit.Test;

import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;

import static org.junit.Assert.*;

/** Executes the Hadoop release jar and the short-name fallback used by Ranger PDP. */
public final class KerberosNameOracle {
    @Test
    public void authToLocal() throws Exception {
        // Hadoop stores its rules and the JDK caches its realm process-wide.
        // Keep both isolated from the other tests in the Ranger oracle.
        Process child = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Djava.security.krb5.realm=PDP.TEST", "-Djava.security.krb5.kdc=localhost",
                "-cp", System.getProperty("java.class.path"), getClass().getName()).inheritIO().start();
        assertEquals("Hadoop auth_to_local", 0, child.waitFor());
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("--lower")) {
            System.out.println(lowerDigests());
            return;
        }
        JsonNode cases = new ObjectMapper().readTree(Path.of("/fixtures/kerberos/names.json").toFile());
        assertEquals("PDP.TEST", KerberosName.getDefaultRealm());
        assertEquals(java.nio.file.Files.readString(Path.of("/fixtures/kerberos/lower.sha256")).trim(),lowerDigests());
        for (String suffix : java.util.List.of("g", "g/L")) {
            KerberosName.setRules("RULE:[1:$1]s//X/" + suffix + " DEFAULT");
            char c = suffix.equals("g") ? 'X' : 'x';
            String mapped = new KerberosName("😀@PDP.TEST").getShortName();
            assertEquals(new String(new char[]{c, 0xd83d, c, 0xde00, c}), mapped);
        }
        for (JsonNode row : cases) {
            String rules = StringUtils.defaultIfBlank(row.path("rules").asText(), "DEFAULT").trim();
            if (row.path("invalid").asBoolean()) {
                assertThrows(rules, IllegalArgumentException.class, () -> KerberosName.setRules(rules));
                continue;
            }
            KerberosName.setRules(rules);
            var entries = row.path("names").fields();
            while (entries.hasNext()) {
                var entry = entries.next();
                String principal = entry.getKey();
                String shortName = null;
                try {
                    shortName = new KerberosName(principal).getShortName();
                } catch (Exception ignored) {
                    // KerberosAuthNHandler.applyNameRules handles Hadoop exceptions here.
                }
                if (StringUtils.isBlank(shortName)) {
                    shortName = StringUtils.substringBefore(StringUtils.substringBefore(principal, "@"), "/");
                }
                assertEquals(rules + " on " + principal, entry.getValue().asText(), shortName);
            }
        }
    }

    static String lowerDigests() throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            if (cp >= 0xd800 && cp <= 0xdfff) continue;
            addLower(digest, Character.toString(cp));
        }
        String scalars = HexFormat.of().formatHex(digest.digest());
        String[] parts = {"","A","a","Σ","ς","1",".","_","-",":","'","/"," ","\u0301","\u200d","\uffff","😀","𐐀","𐕰","界"};
        for (String left : parts) for (String right : parts) {
            for (String prefix : new String[]{"","A","A1","Σ"}) {
                for (String suffix : new String[]{"","A","1A","Σ"}) addLower(digest,prefix+left+"Σ"+right+suffix);
            }
        }
        return scalars+" "+HexFormat.of().formatHex(digest.digest());
    }

    private static void addLower(MessageDigest digest,String input) {
        digest.update(input.toLowerCase(Locale.ENGLISH).getBytes(StandardCharsets.UTF_8));
        digest.update((byte)0xff);
    }
}
