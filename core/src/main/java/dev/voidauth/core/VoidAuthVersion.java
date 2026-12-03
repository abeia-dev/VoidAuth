package dev.voidauth.core;

import java.util.Objects;

/**
 * Minimal dot-separated version used to compare GitHub release tags with the running version.
 *
 * <p>Accepts an optional leading {@code v} (tags like {@code v0.1.2}), numeric dot segments
 * ({@code 0.1.0}, {@code 0.10.0}) and an optional pre-release suffix ({@code 0.1.0-beta}).
 * Numeric segments compare numerically, so {@code 0.10.0} is newer than {@code 0.9.9}.
 * A version without a pre-release suffix is newer than the same version with one, and
 * missing trailing segments count as zero ({@code 0.1} equals {@code 0.1.0}).</p>
 */
public record VoidAuthVersion(String raw) implements Comparable<VoidAuthVersion> {

    public VoidAuthVersion {
        Objects.requireNonNull(raw, "raw");
        raw = raw.trim();
        if (raw.isEmpty()) throw new IllegalArgumentException("version must not be blank");
    }

    /** Parses a release tag or version string, stripping an optional leading {@code v}/{@code V}. */
    public static VoidAuthVersion parse(String value) {
        Objects.requireNonNull(value, "value");
        String trimmed = value.trim();
        if (trimmed.length() > 1 && (trimmed.charAt(0) == 'v' || trimmed.charAt(0) == 'V')
                && Character.isDigit(trimmed.charAt(1))) {
            trimmed = trimmed.substring(1);
        }
        return new VoidAuthVersion(trimmed);
    }

    /** Compares two version strings; positive when {@code a} is newer than {@code b}. */
    public static int compare(String a, String b) {
        return parse(a).compareTo(parse(b));
    }

    /** The normalized version without a leading {@code v}, e.g. {@code 0.1.2}. */
    public String normalized() {
        return raw;
    }

    @Override public int compareTo(VoidAuthVersion other) {
        String[] a = split(raw);
        String[] b = split(other.raw);
        int base = compareBase(a[0], b[0]);
        return base != 0 ? base : comparePreRelease(a[1], b[1]);
    }

    private static String[] split(String version) {
        int dash = version.indexOf('-');
        if (dash < 0) return new String[] {version, ""};
        return new String[] {version.substring(0, dash), version.substring(dash + 1)};
    }

    private static int compareBase(String a, String b) {
        String[] as = a.split("\\.");
        String[] bs = b.split("\\.");
        int length = Math.max(as.length, bs.length);
        for (int i = 0; i < length; i++) {
            String sa = i < as.length ? as[i] : "0";
            String sb = i < bs.length ? bs[i] : "0";
            int cmp = compareSegment(sa, sb);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int compareSegment(String a, String b) {
        if (isDigits(a) && isDigits(b)) return compareNumeric(a, b);
        return a.compareTo(b);
    }

    private static boolean isDigits(String value) {
        if (value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) return false;
        }
        return true;
    }

    private static int compareNumeric(String a, String b) {
        String na = stripLeadingZeros(a);
        String nb = stripLeadingZeros(b);
        if (na.length() != nb.length()) return Integer.compare(na.length(), nb.length());
        return na.compareTo(nb);
    }

    private static String stripLeadingZeros(String value) {
        int i = 0;
        while (i < value.length() - 1 && value.charAt(i) == '0') i++;
        return value.substring(i);
    }

    private static int comparePreRelease(String a, String b) {
        if (a.isEmpty() && b.isEmpty()) return 0;
        if (a.isEmpty()) return 1;  // release > pre-release
        if (b.isEmpty()) return -1;
        return a.compareTo(b);
    }

    @Override public String toString() {
        return raw;
    }
}
