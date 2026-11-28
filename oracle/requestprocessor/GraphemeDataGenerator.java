package org.apache.ranger.plugin.policyengine;

import com.google.gson.Gson;
import java.io.OutputStreamWriter;
import java.lang.invoke.MethodHandles;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.zip.GZIPOutputStream;

/** Record the Unicode grapheme classes of the pinned JDK, without copying its code. */
public class GraphemeDataGenerator {
    public static void main(String[] args) throws Throwable {
        var type = Class.forName("java.util.regex.Grapheme");
        var method = type.getDeclaredMethod("getType", int.class);
        method.setAccessible(true);
        var getType = MethodHandles.lookup().unreflect(method);
        var classes = new LinkedHashMap<String,List<Integer>>();
        var byId = new ArrayList<List<Integer>>();
        for (String name : List.of("OTHER","CR","LF","CONTROL","EXTEND","ZWJ","RI","PREPEND",
                                   "SPACINGMARK","L","V","T","LV","LVT","EXTENDED_PICTOGRAPHIC")) {
            var field = type.getDeclaredField(name);
            field.setAccessible(true);
            if (field.getInt(null) != byId.size()) throw new IllegalStateException(name);
            List<Integer> ranges = new ArrayList<>();
            classes.put(name, ranges);
            byId.add(ranges);
        }
        for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
            var ranges = byId.get((int)getType.invokeExact(cp));
            int n = ranges.size();
            if (n > 0 && ranges.get(n - 1) == cp - 1) ranges.set(n - 1, cp);
            else { ranges.add(cp); ranges.add(cp); }
        }
        var data = new LinkedHashMap<String,Object>();
        data.put("version", System.getProperty("java.runtime.version"));
        data.put("sets", classes);
        try (var out = new OutputStreamWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))), StandardCharsets.UTF_8)) {
            new Gson().toJson(data, out);
        }
    }
}
