import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.function.LongConsumer;
import org.mozilla.javascript.*;

/** Hash the actual Rhino Array.toSource output without parsing its result. */
public final class ArraySourceNumbers {
  public static void main(String[] args) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (Context cx = Context.enter()) {
      Scriptable scope = cx.initStandardObjects(), array = cx.newArray(scope, 1);
      LongConsumer observe = bits -> {
        array.put(0, array, Double.longBitsToDouble(bits));
        String source = (String) ScriptableObject.callMethod(cx, array, "toSource", new Object[0]);
        digest.update((Long.toHexString(bits) + "\t" + source + "\n").getBytes(StandardCharsets.US_ASCII));
      };
      for (long i = 0; i < 1024; i++) { observe.accept(i); observe.accept(i ^ Long.MIN_VALUE); }
      for (int e = 0; e < 2048; e++)
        for (int d = -2; d <= 2; d++) observe.accept(((long) e << 52) + d);
      for (int e = -323; e <= 308; e++) {
        long base = Double.doubleToRawLongBits(Double.parseDouble("1e" + e));
        for (int d = -4; d <= 4; d++) observe.accept(base + d);
      }
      long random = 1541;
      for (int i = 0; i < 32768; i++) {
        random ^= random << 13;
        random ^= random >>> 7;
        random ^= random << 17;
        observe.accept(random);
      }
    }
    String actual = HexFormat.of().formatHex(digest.digest());
    System.out.println("RHINO_ARRAY_NUMBERS " + actual);
    if (args.length != 0 && !Files.readString(Path.of(args[0])).trim().equals(actual))
      throw new AssertionError("Rhino array number spellings changed");
  }
}
