import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.mozilla.javascript.Context;
import org.mozilla.javascript.Function;
import org.mozilla.javascript.Scriptable;
import org.mozilla.javascript.ScriptableObject;

/** Measures the actual Rhino function on binary64 inputs around every binary16 rounding boundary. */
public final class Float16Oracle {
    private final Context cx;
    private final Scriptable scope;
    private final Scriptable math;
    private final Function round;
    private final MessageDigest digest;
    private final ByteBuffer pair = ByteBuffer.allocate(16);
    private int count;

    private Float16Oracle(Context cx) throws Exception {
        this.cx = cx;
        this.scope = cx.initStandardObjects();
        this.math = (Scriptable) ScriptableObject.getProperty(scope, "Math");
        this.round = (Function) ScriptableObject.getProperty(math, "f16round");
        this.digest = MessageDigest.getInstance("SHA-256");
    }

    private void measure(double input) {
        double output = Context.toNumber(round.call(cx, scope, math, new Object[] {input}));
        pair.clear();
        pair.putLong(Double.doubleToLongBits(input)).putLong(Double.doubleToLongBits(output));
        digest.update(pair.array());
        count++;
    }

    private void bothSigns(double input) {
        measure(input);
        measure(-input);
    }

    private static double decodePositive(int bits) {
        int exponent = bits >>> 10;
        int fraction = bits & 1023;
        return exponent == 0 ? Math.scalb((double) fraction, -24)
                : Math.scalb((double) (1024 + fraction), exponent - 25);
    }

    private String observations() {
        for (int bits = 0; bits < 0x7c00; bits++) {
            double lower = decodePositive(bits);
            double upper = decodePositive(bits + 1); // 65536 above the largest finite value
            double midpoint = (lower + upper) / 2;
            bothSigns(lower);
            bothSigns(Math.nextDown(midpoint));
            bothSigns(midpoint);
            bothSigns(Math.nextUp(midpoint));
        }
        // Finer spacing exercises the extra transitions in NativeMath's exponent-zero branch.
        for (int i = 2048; i <= 4096; i++) {
            double point = Math.scalb((double) i, -26);
            bothSigns(Math.nextDown(point));
            bothSigns(point);
            bothSigns(Math.nextUp(point));
        }
        for (double value : new double[] {Double.MIN_VALUE, Double.MIN_NORMAL, Double.MAX_VALUE,
                Double.POSITIVE_INFINITY, Double.NaN}) {
            bothSigns(value);
        }
        return count + " " + HexFormat.of().formatHex(digest.digest());
    }

    public static void main(String[] args) throws Exception {
        try (Context cx = Context.enter()) {
            cx.setLanguageVersion(Context.VERSION_ES6);
            String observation = new Float16Oracle(cx).observations();
            System.out.println("RHINO_F16ROUND " + observation);
            if (args.length == 1 && !Files.readString(Path.of(args[0])).trim().equals(observation)) {
                throw new AssertionError("Rhino f16round observations changed");
            }
        }
    }
}
