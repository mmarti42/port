import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import org.junit.Test;
import static org.junit.Assert.*;

public final class ExactJsonTest {
  private static JsonElement json(String value) { return JsonParser.parseString(value); }
  private static boolean equal(String a, String b) { return ExactJson.equal(json(a), json(b)); }

  @Test public void adjacentPolicyIdsAndVersionsDiffer() {
    String grant = "{\"permissions\":[{\"policy\":{\"id\":9007199254740993,\"version\":9223372036854775807}}]}";
    assertFalse(equal(grant, grant.replace("9007199254740993", "9007199254740992")));
    assertFalse(equal(grant, grant.replace("9223372036854775807", "9223372036854775806")));
    assertFalse(equal("-9223372036854775808", "-9223372036854775807"));
    assertTrue(ExactJson.equal(new JsonPrimitive(Long.MAX_VALUE), json("9223372036854775807")));
    assertFalse(ExactJson.equal(new JsonPrimitive(Long.MAX_VALUE), json("9223372036854775806")));
  }

  @Test public void exactDecimalValuesAndExponents() {
    assertTrue(equal("9007199254740993", "9.00719925474099300e15"));
    assertFalse(equal("9007199254740992.1", "9007199254740992.2"));
    assertTrue(equal("-0.00e100", "0"));
    assertTrue(equal("10e2147483648", "1e2147483649"));
    assertFalse(equal("1e-2147483649", "0"));
    assertFalse(equal("18446744073709551616", "0"));
  }

  @Test public void objectKeysArrayOrderAndScalarTypes() {
    assertTrue(equal("{\"id\":1,\"v\":[true,null,3]}", "{\"v\":[true,null,3.0],\"id\":1}"));
    assertFalse(equal("[1,2]", "[2,1]"));
    assertFalse(equal("[1]", "[1,1]"));
    assertFalse(equal("{\"a\":null}", "{\"b\":null}"));
    assertFalse(equal("{\"a\":null}", "{}"));
    assertFalse(equal("null", "\"null\""));
    assertFalse(equal("100", "\"100\""));
    assertFalse(equal("true", "1"));
  }
}
