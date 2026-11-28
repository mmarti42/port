package org.apache.ranger.plugin.policyengine;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.BreakIterator;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.zip.GZIPOutputStream;

/** Generates the Unicode and English word-break data used by Hadoop's /L.
 * Run in the pinned oracle JDK with --add-opens java.base/sun.text=ALL-UNNAMED
 * and --add-opens java.base/java.lang=ALL-UNNAMED; the argument is the output file.
 */
public final class KerberosLowerData {
    public static void main(String[] args) throws Exception {
        var words = BreakIterator.getWordInstance(Locale.ENGLISH);
        Class<?> cls = words.getClass();
        var category = cls.getDeclaredMethod("lookupCategory", int.class);
        category.setAccessible(true);
        var isCased = Class.forName("java.lang.ConditionalSpecialCasing").getDeclaredMethod("isCased", int.class);
        isCased.setAccessible(true);
        var data = new LinkedHashMap<String,Object>();
        var lower = new ArrayList<int[]>();
        var categories = new ArrayList<int[]>();
        int previous = -1;
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            int mapped = Character.toLowerCase(cp);
            if (mapped != cp) lower.add(new int[]{cp, mapped});
            int flags = (((int)category.invoke(words, cp) + 1) << 1) | ((boolean)isCased.invoke(null, cp) ? 1 : 0);
            if (flags != previous) categories.add(new int[]{cp,flags});
            previous = flags;
        }
        data.put("lower", lower);
        data.put("categories", categories);
        for (String name : new String[]{"stateTable","backwardsStateTable","numCategories","lookaheadStates","endStates"}) {
            Field f = cls.getDeclaredField(name);
            f.setAccessible(true);
            data.put(name, f.get(words));
        }
        try (var out = new GZIPOutputStream(Files.newOutputStream(Path.of(args[0])))) {
            new ObjectMapper().writeValue(out, data);
        }
    }
}
