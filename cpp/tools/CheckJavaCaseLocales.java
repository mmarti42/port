import java.text.BreakIterator;
import java.lang.reflect.Field;
import java.util.*;

/** Reproduce the locale-provider paths used by JDK 17 special casing. */
public class CheckJavaCaseLocales {
    static void confirmDictionaryScope() throws Exception {
        var iter = BreakIterator.getWordInstance(Locale.forLanguageTag("th"));
        var base = iter.getClass().getSuperclass();
        Field state = base.getDeclaredField("stateTable"), end = base.getDeclaredField("endStates"),
              categories = base.getDeclaredField("numCategories"), dict = iter.getClass().getDeclaredField("categoryFlags");
        var category = base.getDeclaredMethod("lookupCategory",int.class);
        for (var f : List.of(state,end,categories,dict)) f.setAccessible(true);
        category.setAccessible(true);
        int cols = categories.getInt(iter), sigma = (int)category.invoke(iter,(int)'Σ');
        short[] table = (short[])state.get(iter);
        boolean[] ends = (boolean[])end.get(iter), flags = (boolean[])dict.get(iter);
        // Can a dictionary refinement ever split a word containing sigma?
        record Node(int state, boolean sigma, int dictionaryChars) {}
        var seen = new HashSet<Node>();
        var queue = new ArrayDeque<Node>();
        queue.add(new Node(1,false,0));
        while (!queue.isEmpty()) {
            var n = queue.removeFirst();
            if (!seen.add(n)) continue;
            if (ends[n.state()] && n.sigma() && n.dictionaryChars() >= 2) {
                System.out.println("Thai dictionary refinement is reachable in a word containing sigma");
                return;
            }
            for (int cat = 0; cat < cols; cat++) {
                int next = table[n.state()*cols+cat];
                if (next != 0) queue.add(new Node(next,n.sigma() || cat == sigma,Math.min(2,n.dictionaryChars()+(flags[cat]?1:0))));
            }
        }
        System.out.println("Thai dictionary proof: " + seen.size() + " reachable DFA states with sigma/dictionary-count annotations");
    }

    public static void main(String[] args) throws Exception {
        var root = BreakIterator.getWordInstance(Locale.ROOT);
        var exceptional = new TreeMap<String,String>();
        for (Locale locale : Locale.getAvailableLocales()) {
            var word = BreakIterator.getWordInstance(locale);
            if (!root.equals(word)) exceptional.put(locale.toLanguageTag(),word.getClass().getName());
        }
        System.out.println("JDK " + Runtime.version() + ", locale count " + Locale.getAvailableLocales().length + ", distinct from root " + exceptional);
        var thai = Locale.forLanguageTag("th");
        var contexts = List.of("", "A", "1", "Σ", "a", "'", "1'2", ".", "ภาษา", "ไทย", "ก", "ภาษาไทย", "ขาราชการ", "、", "あ");
        int differences = 0;
        for (var a : contexts) for (var b : contexts) for (var c : contexts) {
            String s = a + b + "Σ" + c;
            if (!s.toLowerCase(Locale.ROOT).equals(s.toLowerCase(thai))) {
                if (differences < 15) System.out.println(s + ": root " + s.toLowerCase(Locale.ROOT) + ", th " + s.toLowerCase(thai));
                differences++;
            }
        }
        System.out.println("Thai/ROOT final sigma differences " + differences);
        confirmDictionaryScope();
    }
}
