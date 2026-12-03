package com.cardvault;

public final class Json {
    private Json() {}
    public static String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }
    /** Extract a string field from a flat JSON object. Returns null if absent. */
    public static String str(String body, String field) {
        if (body == null) return null;
        String key = "\"" + field + "\"";
        int i = body.indexOf(key);
        if (i < 0) return null;
        int colon = body.indexOf(':', i + key.length());
        if (colon < 0) return null;
        int p = colon + 1;
        while (p < body.length() && Character.isWhitespace(body.charAt(p))) p++;
        if (p >= body.length() || body.charAt(p) != '"') return null;
        StringBuilder sb = new StringBuilder();
        for (int j = p + 1; j < body.length(); j++) {
            char c = body.charAt(j);
            if (c == '\\' && j + 1 < body.length()) { sb.append(body.charAt(++j)); continue; }
            if (c == '"') return sb.toString();
            sb.append(c);
        }
        return null;
    }
    public static Long num(String body, String field) {
        if (body == null) return null;
        String key = "\"" + field + "\"";
        int i = body.indexOf(key);
        if (i < 0) return null;
        int colon = body.indexOf(':', i + key.length());
        if (colon < 0) return null;
        int p = colon + 1;
        while (p < body.length() && Character.isWhitespace(body.charAt(p))) p++;
        int start = p;
        while (p < body.length() && (Character.isDigit(body.charAt(p)) || body.charAt(p) == '-')) p++;
        if (start == p) return null;
        try { return Long.parseLong(body.substring(start, p)); } catch (NumberFormatException e) { return null; }
    }
}
