import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.math.BigDecimal;
import java.math.BigInteger;

/** Structural comparison for the wire oracle. Gson 2.9 compares parsed numbers via double. */
final class ExactJson {
  private ExactJson() {}

  static boolean equal(JsonElement left, JsonElement right) {
    if (left == right) return true;
    if (left == null || right == null) return false;

    if (left.isJsonObject() && right.isJsonObject()) {
      JsonObject a = left.getAsJsonObject(), b = right.getAsJsonObject();
      if (a.size() != b.size()) return false;
      for (var field : a.entrySet()) {
        if (!equal(field.getValue(), b.get(field.getKey()))) return false;
      }
      return true;
    }
    if (left.isJsonArray() && right.isJsonArray()) {
      JsonArray a = left.getAsJsonArray(), b = right.getAsJsonArray();
      if (a.size() != b.size()) return false;
      for (int i = 0; i < a.size(); i++) {
        if (!equal(a.get(i), b.get(i))) return false;
      }
      return true;
    }
    if (left.isJsonPrimitive() && right.isJsonPrimitive()
        && left.getAsJsonPrimitive().isNumber() && right.getAsJsonPrimitive().isNumber()) {
      String a = left.getAsString(), b = right.getAsString();
      return a.equals(b) || decimal(a).equals(decimal(b));
    }
    return left.equals(right);
  }

  // Represent the value as an integer coefficient times ten to a power.
  // Keeping the written exponent separate avoids BigDecimal's int scale
  // limit and does not allocate a decimal expansion for exponent notation.
  private record Decimal(BigInteger coefficient, BigInteger power) {}

  private static Decimal decimal(String text) {
    int e = Math.max(text.indexOf('e'), text.indexOf('E'));
    BigDecimal coefficient = new BigDecimal(e < 0 ? text : text.substring(0, e)).stripTrailingZeros();
    if (coefficient.signum() == 0) return new Decimal(BigInteger.ZERO, BigInteger.ZERO);
    BigInteger exponent = e < 0 ? BigInteger.ZERO : new BigInteger(text.substring(e + 1));
    return new Decimal(coefficient.unscaledValue(), exponent.subtract(BigInteger.valueOf(coefficient.scale())));
  }
}
