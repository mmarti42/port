import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.text.BreakIterator;
import java.util.*;
import java.util.zip.GZIPOutputStream;

/** Export sparse transitions of the Thai dictionary supplied by the oracle JDK. */
public class GenerateJavaThaiDictionary {
    static Object field(Object o, String name) throws ReflectiveOperationException {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    public static void main(String[] args) throws Exception {
        var iter = BreakIterator.getWordInstance(Locale.forLanguageTag("th"));
        var dictionary = field(iter, "dictionary");
        var bmp = field(dictionary,"columnMap");
        var supplementary = field(dictionary,"supplementaryCharColumnMap");
        var bmpLookup = bmp.getClass().getDeclaredMethod("elementAt",char.class);
        var supplementaryLookup = supplementary.getClass().getDeclaredMethod("getValue",int.class);
        var next = dictionary.getClass().getDeclaredMethod("getNextState",int.class,int.class);
        for (var m : List.of(bmpLookup,supplementaryLookup,next)) m.setAccessible(true);
        final int states = ((short[])field(dictionary,"rowIndex")).length;
        var columns = new TreeSet<Integer>();
        try (var out = new PrintWriter(new GZIPOutputStream(Files.newOutputStream(Path.of(args[0]))),
                                      false, StandardCharsets.US_ASCII)) {
            out.printf("// Thai Dictionary, JDK %s. See cpp/licenses/ThaiDictionary.md.%n", Runtime.version());
            out.println("constexpr struct {int first, column;} dictionaryColumns[]{");
            int previous = -1;
            for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
                int col = cp <= 0xffff ? (byte)bmpLookup.invoke(bmp,(char)cp) : (int)supplementaryLookup.invoke(supplementary,cp);
                if (col != previous) out.printf("{%d,%d},%n",cp,col);
                columns.add(col); previous=col;
            }
            out.println("};\nconstexpr struct {short column, next;} dictionaryEdges[]{");
            int[] offsets = new int[states+1];
            int edges = 0;
            for (int state = 0; state < states; state++) {
                offsets[state] = edges;
                for (int col : columns) {
                    short destination = (short)next.invoke(dictionary,state,col);
                    if (destination != 0) { out.printf("{%d,%d},%n",col,(int)destination); edges++; }
                }
            }
            offsets[states] = edges;
            out.println("};\nconstexpr int dictionaryOffsets[]{");
            for (int offset : offsets) out.printf("%d,%n",offset);
            out.println("};");
            System.out.printf("%d Thai dictionary states, %d sparse edges%n",states,edges);
        }
    }
}
