package com.cardvault;

public final class Luhn {
    private Luhn() {}
    public static boolean isValid(String pan) {
        if (pan == null) return false;
        String d = pan.replace(" ", "").replace("-", "");
        if (d.length() < 13 || d.length() > 19) return false;
        int sum = 0; boolean alt = false;
        for (int i = d.length() - 1; i >= 0; i--) {
            char c = d.charAt(i);
            if (c < '0' || c > '9') return false;
            int n = c - '0';
            if (alt) { n *= 2; if (n > 9) n -= 9; }
            sum += n; alt = !alt;
        }
        return sum % 10 == 0;
    }
    public static String mask(String pan) {
        if (pan == null || pan.length() < 10) return "****";
        return pan.substring(0, 6) + "******" + pan.substring(pan.length() - 4);
    }
}
