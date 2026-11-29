package org.apache.ranger.plugin.policyengine;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Inspect JDK search state at the API boundary, including each loop's failed UTF-16 positions. */
public final class GraphemeLoopStateOracle {
    private static Field field(String name) throws Exception {
        Field f = Matcher.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }
    private static final String BODY = "(?:a?b)";
    private static final String END = "b|a\\b{g}\\p{M}";
    private static final List<String> PATTERNS = List.of(
        BODY+"+"+END, BODY+"*"+END, BODY+"{2,}"+END, BODY+"{1,4}"+END, BODY+"+?"+END,
        BODY+"+"+END+"|\\1", "("+BODY+"+)"+END, "(?="+BODY+"+b)b|a\\b{g}\\p{M}",
        "(?:"+BODY+"+c)?"+END, BODY+"+c|"+BODY+"+"+END, BODY+"+|a\\b{g}\\p{M}"
    );
    private static final List<String> INPUTS = List.of("", "baba", "babab", "bbaba", "aba\u0301",
        "xbaba", "😀baba", "\ud800baba", "ba\udc00ba", "a\u0301baba", "baba\u0301", "abbbaba");
    private static final List<String> EMPTY_PATTERNS = List.of(
        "(?:a?|b){2,}x|ab\\b{g}", "(?:a?|b){2,4}x|ab\\b{g}", "(?:a?|b){2,}?x|ab\\b{g}",
        "(?:a?|b){3}x|ab\\b{g}", "(?:a?|b){2,}x|ab\\b{g}|\\1", "(?:a?|b)+x|ab\\b{g}",
        "(?:a?|b){2,}x|(?:a?|b){3}y|ab\\b{g}", "(?:(?:a?|b){2}){2,}?x|ab\\b{g}"
    );
    private static final List<String> EMPTY_INPUTS = List.of("", "ab", "aba", "abaab", "ababab", "abaax", "abxab",
        "baabay", "😀abaab", "\ud800abaab", "ab\udc00aab", "a\u0301abaab", "abaab\u0301", "abaababaab");

    private static String observe(Matcher matcher, String input, int start, Field last, Field memory, Method contains)
            throws Exception {
        int before = last.getInt(matcher);
        String hit;
        try {
            boolean found = start < 0 ? matcher.find() : matcher.find(start);
            hit = found ? matcher.start() + ":" + matcher.end() : "none";
        } catch (StringIndexOutOfBoundsException error) {
            hit = "bounds";
        }
        List<List<Integer>> slots = new ArrayList<>();
        for (Object slot : (Object[]) memory.get(matcher)) {
            List<Integer> positions = new ArrayList<>();
            if (slot != null) for (int i=0; i<=input.length(); i++) {
                if ((boolean) contains.invoke(slot, i)) positions.add(i);
            }
            slots.add(positions);
        }
        return before + "\t" + hit + "\t" + last.getInt(matcher) + "\t" + slots;
    }

    public static void main(String[] args) throws Exception {
        Field last = field("last"), memory = field("localsPos");
        Method contains = Class.forName("java.util.regex.IntHashSet").getDeclaredMethod("contains", int.class);
        contains.setAccessible(true);
        List<String> rows = new ArrayList<>();
        rows.add("pattern\tinputUTF16\toperation\tpriorLast\tmatch\tlast\tfailedPositions");
        boolean emptyLoops = args.length == 3 && args[2].equals("empty");
        for (String source : emptyLoops ? EMPTY_PATTERNS : PATTERNS) for (String input : emptyLoops ? EMPTY_INPUTS : INPUTS) {
            Pattern p = Pattern.compile(source);
            String prefix = source + "\t" + CompoundUTF16Oracle.units(input) + "\t";
            for (int start=0; start<=input.length(); start++) {
                rows.add(prefix+"find("+start+")\t"+observe(p.matcher(input), input, start, last, memory, contains));
            }
            Matcher chain=p.matcher(input);
            for (int step=0; step<=input.length()+1; step++) {
                String observation=observe(chain, input, -1, last, memory, contains);
                rows.add(prefix+"next("+step+")\t"+observation);
                if (observation.contains("\tnone\t") || observation.contains("\tbounds\t")) break;
            }
        }
        var path=Path.of(args[1]);
        if ("record".equals(args[0])) Files.writeString(path, String.join("\n",rows)+"\n");
        else if (!Files.readAllLines(path).equals(rows)) throw new AssertionError("JDK loop search state changed");
        System.out.println("JDK_LOOP_STATE " + (rows.size()-1) + " observations");
    }
}
