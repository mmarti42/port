package org.apache.ranger.plugin.policyengine;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Checks HashMap.putAll's lazy initial capacity without allocating a table.
 * Run in its own verification JVM with java.base/java.util opened to this probe. */
public final class BulkCapacityOracle {
    public static void main(String[] args) throws Exception {
        Field threshold = HashMap.class.getDeclaredField("threshold");
        Field table = HashMap.class.getDeclaredField("table");
        threshold.setAccessible(true);
        table.setAccessible(true);
        int checked = 0;
        for (String row : Files.readAllLines(Path.of(args[0]))) {
            String[] columns = row.split("\\t", -1);
            if (columns.length != 2) throw new IllegalArgumentException("expected two TSV columns");
            int size = Integer.parseInt(columns[0]);
            int expected = Integer.parseInt(columns[1]);
            Map<String, String> sizeOnly = new AbstractMap<>() {
                @Override public int size() { return size; }
                @Override public Set<Entry<String, String>> entrySet() { return Set.of(); }
            };
            HashMap<String, String> destination = new HashMap<>();
            destination.putAll(sizeOnly);
            int actual = threshold.getInt(destination);
            if (table.get(destination) != null || actual != expected) {
                throw new AssertionError("size " + size + ": threshold " + actual + ", expected " + expected);
            }
            checked++;
        }
        if (checked != 22) throw new AssertionError("expected 22 observations, read " + checked);
        System.out.println("JDK_HASHMAP_BULK_CAPACITY " + checked + " thresholds, no tables allocated");
    }
}
