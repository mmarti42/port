package org.apache.ranger.plugin.policyengine;

/** UTF-8 transports cannot encode an unpaired UTF-16 unit. JSON escapes can. */
final class JavaJsonWriter {
    private static final String HEX = "0123456789abcdef";

    static String wire(String input) {
        StringBuilder escaped = null;
        int begin = 0;
        for (int i = 0; i < input.length(); ++i) {
            char unit = input.charAt(i);
            if (!Character.isSurrogate(unit)) continue;
            if (Character.isHighSurrogate(unit) && i + 1 < input.length()
                    && Character.isLowSurrogate(input.charAt(i + 1))) {
                ++i;
                continue;
            }
            if (escaped == null) escaped = new StringBuilder(input.length() + 5);
            escaped.append(input, begin, i).append("\\u");
            for (int shift = 12; shift >= 0; shift -= 4) escaped.append(HEX.charAt((unit >> shift) & 15));
            begin = i + 1;
        }
        return escaped == null ? input : escaped.append(input, begin, input.length()).toString();
    }

    private JavaJsonWriter() {}
}
