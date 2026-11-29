package com.guardianeye.phishing;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Transparent, rule-based phishing-URL heuristics.
 *
 * <p>Safety: the URL is treated purely as text. This class never opens a connection, resolves a
 * host name, downloads anything or launches a browser. It does not consult a threat-intelligence
 * feed, so a "Low Risk" result is not a guarantee that a site is safe.</p>
 */
public final class UrlAnalyzer {

    public static final int MAX_LENGTH = 2048;

    private static final Pattern SCHEME_URL = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*)://(.*)$", Pattern.DOTALL);
    private static final Pattern DANGEROUS_SCHEME = Pattern.compile("^(javascript|data|vbscript|file|blob|about):.*",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern NON_WEB_SCHEME = Pattern.compile("^(mailto|tel|sms|sip):.*",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final Pattern DOMAIN_IN_SUBDOMAIN = Pattern.compile(
            "(^|\\.)[a-z0-9-]{2,}\\.(com|net|org|co|gov|edu|io|info|biz)(\\.|$)");
    private static final Pattern PERCENT = Pattern.compile("%[0-9a-fA-F]{2}");

    private static final Set<String> SHORTENERS = Set.of("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "bl.ink",
            "lnkd.in", "s.id", "v.gd", "shorte.st", "adf.ly", "soo.gd", "clck.ru", "qr.ae", "trib.al");

    private static final Set<String> SUSPICIOUS_TLDS = Set.of("zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz",
            "top", "click", "work", "support", "country", "loan", "men", "party", "review", "stream", "download",
            "racing", "win", "bid", "gdn", "icu", "cyou", "rest", "monster", "sbs", "cfd", "buzz", "cam");

    private static final Set<String> FREE_HOSTING = Set.of("blogspot.com", "weebly.com", "wixsite.com",
            "000webhostapp.com", "firebaseapp.com", "web.app", "pages.dev", "netlify.app", "vercel.app",
            "herokuapp.com", "glitch.me", "workers.dev", "duckdns.org", "ngrok.io", "ngrok-free.app",
            "github.io", "weeblysite.com", "godaddysites.com");

    private static final Set<String> TWO_PART_SUFFIXES = Set.of("co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
            "com.au", "net.au", "org.au", "co.in", "net.in", "org.in", "co.jp", "co.nz", "com.br", "com.cn",
            "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk", "com.tr", "com.mx", "co.za", "com.sg", "com.my",
            "com.ar", "com.sa", "com.eg", "co.id", "com.bd", "com.np", "com.lk", "co.ke", "co.kr", "com.ng",
            "com.hk", "com.tw", "com.ph", "com.vn", "com.ua", "co.il", "com.co", "com.pe");

    private static final List<String> RISKY_EXTENSIONS = List.of("exe", "scr", "msi", "bat", "cmd", "apk", "jar",
            "js", "vbs", "ps1", "hta", "lnk", "dmg", "iso", "docm", "xlsm", "pif", "com");
    private static final List<String> ARCHIVE_EXTENSIONS = List.of("zip", "rar", "7z", "tar", "gz");

    private static final List<String> KEYWORDS = List.of("login", "log-in", "signin", "sign-in", "verify",
            "verification", "account", "update", "secure", "security", "banking", "confirm", "password",
            "credential", "wallet", "suspend", "unlock", "billing", "invoice", "payment", "authenticate",
            "recover", "helpdesk", "alert", "urgent", "refund", "prize", "giveaway", "claim", "bonus",
            "validate", "expire", "reset");

    /** Words commonly glued to a brand name in fake domains (appleid, mypaypal, amazonsupport ...). */
    private static final List<String> BRAND_AFFIXES = List.of("id", "login", "signin", "support", "help", "pay",
            "secure", "security", "care", "account", "verify", "mail", "service", "services", "store", "my", "get",
            "online", "web", "app");

    /** Brand token -> the registrable domains that genuinely belong to it. */
    private static final Map<String, Set<String>> BRANDS = new LinkedHashMap<>();

    static {
        brand("paypal", "paypal.com", "paypal.me");
        brand("apple", "apple.com", "icloud.com");
        brand("microsoft", "microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com",
                "windows.com", "azure.com");
        brand("google", "google.com", "gmail.com", "youtube.com", "google.com.pk", "google.co.uk");
        brand("amazon", "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.in", "amazon.ca",
                "amazon.it", "amazon.es", "amazon.co.jp", "amazon.com.au", "amazonaws.com");
        brand("facebook", "facebook.com", "fb.com", "messenger.com");
        brand("instagram", "instagram.com");
        brand("whatsapp", "whatsapp.com", "whatsapp.net");
        brand("netflix", "netflix.com");
        brand("linkedin", "linkedin.com");
        brand("twitter", "twitter.com", "x.com");
        brand("dropbox", "dropbox.com");
        brand("github", "github.com", "githubusercontent.com");
        brand("docusign", "docusign.com", "docusign.net");
        brand("dhl", "dhl.com", "dhl.de");
        brand("fedex", "fedex.com");
        brand("chase", "chase.com");
        brand("wellsfargo", "wellsfargo.com");
        brand("bankofamerica", "bankofamerica.com");
        brand("hsbc", "hsbc.com", "hsbc.co.uk", "hsbc.com.pk");
        brand("binance", "binance.com");
        brand("coinbase", "coinbase.com");
        brand("metamask", "metamask.io");
        brand("discord", "discord.com", "discordapp.com", "discord.gg");
        brand("telegram", "telegram.org", "t.me");
        brand("jazzcash", "jazzcash.com.pk");
        brand("easypaisa", "easypaisa.com.pk");
        brand("nadra", "nadra.gov.pk");
    }

    private static void brand(String token, String... domains) {
        BRANDS.put(token, Set.of(domains));
    }

    /** Everything extracted from the text before the rules run. */
    private static final class Parsed {
        String scheme;
        boolean assumed;
        String userInfo = "";
        String host;
        int port = -1;
        boolean ip;
        boolean obfuscatedIp;
        boolean backslash;
        String tail = ""; // path + query + fragment
        String registrable;
    }

    private static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;

        Invalid(String message) {
            super(message);
        }
    }

    // ------------------------------------------------------------------ public API

    public UrlAnalysis analyze(String input) {
        String s = input == null ? "" : input.strip();
        if (s.isEmpty()) {
            return UrlAnalysis.invalid("", "Enter a URL to analyze.");
        }
        if (s.length() > MAX_LENGTH) {
            return UrlAnalysis.invalid(s, "That URL is too long to analyze (maximum " + MAX_LENGTH + " characters).");
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isISOControl(c)) {
                return UrlAnalysis.invalid(s, "The URL contains control characters, which are not valid in a link.");
            }
            if (Character.isWhitespace(c)) {
                return UrlAnalysis.invalid(s, "A URL cannot contain spaces. Remove them (or write them as %20).");
            }
        }
        if (NON_WEB_SCHEME.matcher(s).matches()) {
            return UrlAnalysis.invalid(s, "That is not a web link. Only http and https addresses can be analyzed.");
        }
        if (DANGEROUS_SCHEME.matcher(s).matches()) {
            return dangerousScheme(s);
        }
        try {
            Parsed p = parse(s);
            return evaluate(s, p);
        } catch (Invalid e) {
            return UrlAnalysis.invalid(s, e.getMessage());
        }
    }

    /** Makes a link harmless to paste into chats and documents: hxxps://example[.]com/path */
    public static String defang(String url) {
        String out = url.replaceFirst("(?i)^http", "hxxp");
        int schemeEnd = out.indexOf("://");
        int start = schemeEnd >= 0 ? schemeEnd + 3 : 0;
        int end = out.length();
        for (int i = start; i < out.length(); i++) {
            char c = out.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        return out.substring(0, start) + out.substring(start, end).replace(".", "[.]") + out.substring(end);
    }

    // ------------------------------------------------------------------ parsing

    private static UrlAnalysis dangerousScheme(String s) {
        String scheme = s.substring(0, s.indexOf(':')).toLowerCase(Locale.ROOT);
        List<Indicator> ind = List.of(new Indicator("Not a normal web address",
                "A \"" + scheme + ":\" link is not a website. These links can run code in your browser or point to "
                        + "local or embedded content, and are a common trick in attacks.", 90, Severity.HIGH));
        return new UrlAnalysis(true, "", s, s, false, scheme, "", "", RiskLevel.HIGH, 90, ind);
    }

    private static Parsed parse(String s) throws Invalid {
        Parsed p = new Parsed();
        String rest;
        Matcher m = SCHEME_URL.matcher(s);
        if (m.matches()) {
            p.scheme = m.group(1).toLowerCase(Locale.ROOT);
            rest = m.group(2);
        } else if (s.startsWith("//")) {
            p.scheme = "http";
            p.assumed = true;
            rest = s.substring(2);
        } else {
            p.scheme = "http";
            p.assumed = true;
            rest = s;
        }

        int end = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#' || c == '\\') {
                end = i;
                break;
            }
        }
        String authority = rest.substring(0, end);
        p.tail = rest.substring(end);
        p.backslash = authority.indexOf('\\') >= 0 || p.tail.indexOf('\\') >= 0
                || (end < rest.length() && rest.charAt(end) == '\\');
        if (authority.isEmpty()) {
            throw new Invalid("No website name was found. A link looks like https://example.com/page");
        }

        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            p.userInfo = authority.substring(0, at);
        }
        String hostPort = at >= 0 ? authority.substring(at + 1) : authority;
        if (hostPort.isEmpty()) {
            throw new Invalid("No website name was found after the @ sign.");
        }

        String host;
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close < 0) {
                throw new Invalid("The IPv6 address is missing its closing bracket.");
            }
            host = hostPort.substring(1, close);
            if (!host.matches("[0-9a-fA-F:.]+") || !host.contains(":")) {
                throw new Invalid("That is not a valid IPv6 address.");
            }
            p.ip = true;
            String after = hostPort.substring(close + 1);
            if (!after.isEmpty()) {
                if (!after.startsWith(":")) {
                    throw new Invalid("Unexpected text after the IPv6 address.");
                }
                p.port = parsePort(after.substring(1));
            }
            p.host = host.toLowerCase(Locale.ROOT);
            p.registrable = p.host;
            return p;
        }

        int colon = hostPort.lastIndexOf(':');
        if (colon >= 0) {
            p.port = parsePort(hostPort.substring(colon + 1));
            host = hostPort.substring(0, colon);
        } else {
            host = hostPort;
        }
        host = host.toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new Invalid("No website name was found.");
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '-' || c == '.' || c == '_')) {
                throw new Invalid("The website name contains a character that is not allowed in a domain name: \""
                        + c + "\".");
            }
        }
        if (host.length() > 253) {
            throw new Invalid("The website name is too long to be a real domain.");
        }
        String[] labels = host.split("\\.", -1);
        for (String l : labels) {
            if (l.isEmpty()) {
                throw new Invalid("The website name has an empty part (two dots in a row, or a leading dot).");
            }
            if (l.startsWith("-") || l.endsWith("-")) {
                throw new Invalid("A part of the website name starts or ends with a hyphen, which is not valid.");
            }
            if (l.length() > 63) {
                throw new Invalid("One part of the website name is longer than 63 characters, which is not valid.");
            }
        }

        classifyIp(p, host, labels);
        p.host = host;
        if (p.ip) {
            p.registrable = host;
            return p;
        }
        if (labels.length == 1 && !host.equals("localhost")) {
            if (p.assumed) {
                throw new Invalid("That doesn't look like a web address. Enter something like https://example.com");
            }
        } else if (labels.length > 1) {
            String tld = labels[labels.length - 1];
            if (!tld.startsWith("xn--") && !tld.chars().allMatch(Character::isLetter)) {
                throw new Invalid("\"" + tld + "\" is not a valid domain ending (like .com or .org).");
            }
        }
        p.registrable = registrable(labels);
        return p;
    }

    private static int parsePort(String s) throws Invalid {
        if (s.isEmpty()) {
            return -1;
        }
        if (!s.matches("\\d{1,5}")) {
            throw new Invalid("The port number \"" + s + "\" is not valid.");
        }
        int port = Integer.parseInt(s);
        if (port < 1 || port > 65535) {
            throw new Invalid("The port number must be between 1 and 65535.");
        }
        return port;
    }

    private static void classifyIp(Parsed p, String host, String[] labels) throws Invalid {
        Matcher m = IPV4.matcher(host);
        if (m.matches()) {
            boolean leadingZeros = false;
            for (int i = 1; i <= 4; i++) {
                String part = m.group(i);
                if (Integer.parseInt(part) > 255) {
                    throw new Invalid("That is not a valid IP address (each number must be 0-255).");
                }
                leadingZeros |= part.length() > 1 && part.startsWith("0");
            }
            p.ip = true;
            p.obfuscatedIp = leadingZeros;
            return;
        }
        boolean allDigits = true;
        boolean hex = false;
        for (String l : labels) {
            allDigits &= l.chars().allMatch(Character::isDigit);
            hex |= l.startsWith("0x") && l.length() > 2 && l.substring(2).matches("[0-9a-f]+");
        }
        if (hex) {
            p.ip = true;
            p.obfuscatedIp = true;
        } else if (allDigits) {
            if (labels.length == 1) {
                try {
                    if (Long.parseLong(labels[0]) <= 4294967295L) {
                        p.ip = true;
                        p.obfuscatedIp = true;
                        return;
                    }
                } catch (NumberFormatException ignored) {
                    // fall through to the error below
                }
            }
            throw new Invalid("That is not a valid IP address or website name.");
        }
    }

    private static String registrable(String[] labels) {
        int n = labels.length;
        if (n <= 2) {
            return String.join(".", labels);
        }
        String lastTwo = labels[n - 2] + "." + labels[n - 1];
        int take = TWO_PART_SUFFIXES.contains(lastTwo) ? 3 : 2;
        return String.join(".", java.util.Arrays.copyOfRange(labels, n - take, n));
    }

    // ------------------------------------------------------------------ rules

    private UrlAnalysis evaluate(String input, Parsed p) {
        List<Indicator> ind = new ArrayList<>();
        String analyzed = p.assumed ? "http://" + input.replaceFirst("^//", "") : input;
        String hostLower = p.host;
        String sld = p.ip ? "" : p.registrable.split("\\.", 2)[0];
        String path = p.tail;
        String pathLower = path.toLowerCase(Locale.ROOT);
        String[] labels = hostLower.split("\\.");

        if (p.assumed) {
            ind.add(new Indicator("No http:// or https:// typed",
                    "The text was analyzed as if it started with http://.", 0, Severity.INFO));
        }

        // --- protocol
        if (p.scheme.equals("https")) {
            ind.add(new Indicator("Uses HTTPS",
                    "The connection would be encrypted, but HTTPS alone does not make a site trustworthy: "
                            + "phishing sites use it too.", 0, Severity.INFO));
        } else if (p.scheme.equals("http") && !p.assumed) {
            ind.add(new Indicator("Not encrypted (http)",
                    "Anything typed on this page could be read or altered in transit.", 8, Severity.LOW));
        } else if (!p.scheme.equals("http")) {
            ind.add(new Indicator("Unusual protocol \"" + p.scheme + "\"",
                    "Normal websites use http or https.", 10, Severity.MEDIUM));
        }

        // --- host structure
        if (p.ip) {
            ind.add(new Indicator("IP address instead of a domain name",
                    "Legitimate services almost always use a name. A raw address hides who runs the site.",
                    40, Severity.HIGH));
            if (p.obfuscatedIp) {
                ind.add(new Indicator("Disguised IP address",
                        "The address is written in an unusual form (decimal, hex or octal) that is often used to "
                                + "evade filters.", 10, Severity.HIGH));
            }
        }
        if (!p.userInfo.isEmpty()) {
            boolean looksLikeDomain = p.userInfo.contains(".");
            ind.add(new Indicator("Contains an @ sign before the website name",
                    "Everything before @ is ignored by the browser; the real destination is \"" + hostLower
                            + "\". Attackers put a trusted-looking name first to mislead you.",
                    looksLikeDomain ? 50 : 35, Severity.HIGH));
        }
        if (p.backslash) {
            ind.add(new Indicator("Backslash in the address",
                    "Browsers treat \\ like /, which can be used to disguise where a link really goes.",
                    10, Severity.MEDIUM));
        }
        if (p.port != -1 && p.port != 80 && p.port != 443) {
            ind.add(new Indicator("Unusual port :" + p.port,
                    "Normal websites rarely use a custom port number.", 8, Severity.LOW));
        }

        if (!p.ip) {
            hostRules(ind, p, labels, sld);
        }

        // --- length
        int length = analyzed.length();
        if (length >= 200) {
            ind.add(new Indicator("Extremely long URL (" + length + " characters)",
                    "Very long links are often used to bury the real address.", 15, Severity.MEDIUM));
        } else if (length >= 100) {
            ind.add(new Indicator("Long URL (" + length + " characters)",
                    "Long links make the real destination harder to spot.", 10, Severity.LOW));
        } else if (length >= 75) {
            ind.add(new Indicator("Fairly long URL (" + length + " characters)",
                    "Longer than most legitimate links.", 6, Severity.LOW));
        }

        // --- path and query
        pathRules(ind, p, pathLower);

        // --- keywords
        keywordRules(ind, hostLower, pathLower);

        int score = Math.min(100, ind.stream().mapToInt(Indicator::points).sum());
        RiskLevel risk = score >= 50 ? RiskLevel.HIGH : score >= 25 ? RiskLevel.MEDIUM : RiskLevel.LOW;
        if (risk == RiskLevel.LOW && ind.stream().noneMatch(i -> i.points() > 0)) {
            ind.add(new Indicator("No suspicious patterns found",
                    "None of the checks matched. That does not prove the site is safe.", 0, Severity.INFO));
        }
        ind.sort(Comparator.comparingInt((Indicator i) -> -i.points()));
        return new UrlAnalysis(true, "", input, analyzed, p.assumed, p.scheme, hostLower, p.registrable,
                risk, score, List.copyOf(ind));
    }

    private void hostRules(List<Indicator> ind, Parsed p, String[] labels, String sld) {
        String host = p.host;
        String registrable = p.registrable;
        int registrableLabels = registrable.split("\\.").length;
        int subdomainCount = Math.max(0, labels.length - registrableLabels);
        String tld = labels[labels.length - 1];

        if (SHORTENERS.contains(registrable) || SHORTENERS.contains(host)) {
            ind.add(new Indicator("URL shortener",
                    "Shortened links hide the final destination. Expand it safely before trusting it.",
                    25, Severity.MEDIUM));
        }
        if (labels.length > 1 && SUSPICIOUS_TLDS.contains(tld)) {
            ind.add(new Indicator("Domain ending \"." + tld + "\"",
                    "This ending is cheap or free to register and is overrepresented in phishing campaigns. "
                            + "Many legitimate sites also use it, so this is only a weak signal.", 8, Severity.LOW));
        }
        if (FREE_HOSTING.stream().anyMatch(h -> host.equals(h) || host.endsWith("." + h))) {
            ind.add(new Indicator("Free hosting platform",
                    "Anyone can publish a page here, and attackers often do. Check who actually owns the page.",
                    10, Severity.LOW));
        }

        // --- unusual characters / look-alike domains
        boolean punycode = false;
        for (String l : labels) {
            punycode |= l.startsWith("xn--");
        }
        boolean nonAscii = host.chars().anyMatch(c -> c > 127);
        if (punycode) {
            ind.add(new Indicator("Internationalised (punycode) domain",
                    "Names starting with xn-- can display as look-alike letters from other alphabets.",
                    25, Severity.HIGH));
        }
        if (nonAscii) {
            boolean mixed = false;
            for (String l : labels) {
                mixed |= mixedScripts(l); // mixing inside ONE label is the spoofing trick
            }
            ind.add(new Indicator(mixed ? "Mixed alphabets in the domain" : "Non-English letters in the domain",
                    mixed ? "Mixing alphabets (for example Latin and Cyrillic) is a classic way to forge a "
                            + "well-known name."
                          : "Letters from other alphabets can imitate familiar names.",
                    mixed ? 35 : 20, Severity.HIGH));
        }
        if (host.indexOf('_') >= 0) {
            ind.add(new Indicator("Underscore in the domain",
                    "Underscores are not used in real web host names.", 8, Severity.LOW));
        }

        // --- subdomains / hyphens / digits
        if (subdomainCount >= 5) {
            ind.add(new Indicator("Excessive subdomains (" + subdomainCount + ")",
                    "Stacking many subdomains is used to push the real domain out of sight.", 15, Severity.MEDIUM));
        } else if (subdomainCount >= 3) {
            ind.add(new Indicator("Many subdomains (" + subdomainCount + ")",
                    "More levels than most legitimate sites use.", 10, Severity.LOW));
        }
        if (subdomainCount >= 1) {
            String subPart = host.substring(0, host.length() - registrable.length());
            if (DOMAIN_IN_SUBDOMAIN.matcher(subPart).find()) {
                ind.add(new Indicator("Misleading domain structure",
                        "A name like \"something.com\" appears before the real domain (" + registrable + "), "
                                + "so the address only looks like it belongs to someone else.", 35, Severity.HIGH));
            }
        }
        long hyphens = sld.chars().filter(c -> c == '-').count();
        if (hyphens >= 4) {
            ind.add(new Indicator("Many hyphens in the domain",
                    "Domains stuffed with hyphens often imitate longer official names.", 12, Severity.MEDIUM));
        } else if (hyphens >= 2) {
            ind.add(new Indicator("Several hyphens in the domain",
                    "Real brand domains rarely look like this-is-secure-login.", 8, Severity.LOW));
        }
        long digits = sld.chars().filter(Character::isDigit).count();
        if (digits >= 4 && digits < sld.length()) {
            ind.add(new Indicator("Letters mixed with many digits",
                    "Random-looking numbers in a domain are common in throwaway attack sites.", 6, Severity.LOW));
        }
        if (host.length() > 30) {
            ind.add(new Indicator("Unusually long domain name (" + host.length() + " characters)",
                    "Long names can hide the part that matters.", 6, Severity.LOW));
        }

        brandRules(ind, host, labels, sld, registrable, p.tail.toLowerCase(Locale.ROOT));
    }

    private void brandRules(List<Indicator> ind, String host, String[] labels, String sld, String registrable,
                            String pathLower) {
        String sldNormalized = lookAlikeNormalize(sld);
        Set<String> alreadyFlagged = new LinkedHashSet<>();
        for (Map.Entry<String, Set<String>> b : BRANDS.entrySet()) {
            String token = b.getKey();
            if (b.getValue().contains(registrable)) {
                continue; // genuinely that brand's domain
            }
            if (partsMention(host, token)) {
                alreadyFlagged.add(token);
                ind.add(new Indicator("Imitates the \"" + token + "\" brand",
                        "\"" + token + "\" appears in the address, but the site actually belongs to \""
                                + registrable + "\".", 30, Severity.HIGH));
            } else if (!sld.equals(token) && (sldNormalized.equals(token)
                    || (token.length() >= 6 && levenshtein(sldNormalized, token) == 1))) {
                alreadyFlagged.add(token);
                ind.add(new Indicator("Look-alike spelling of \"" + token + "\"",
                        "\"" + sld + "\" is almost identical to \"" + token + "\" (a typo-squatting trick).",
                        30, Severity.HIGH));
            }
        }
        for (String token : BRANDS.keySet()) {
            if (!alreadyFlagged.contains(token) && token.length() >= 5 && pathLower.contains(token)
                    && !BRANDS.get(token).contains(registrable)) {
                ind.add(new Indicator("Mentions \"" + token + "\" in the path",
                        "The brand name is in the link but the site does not belong to it.", 10, Severity.MEDIUM));
                break;
            }
        }
    }

    private void pathRules(List<Indicator> ind, Parsed p, String pathLower) {
        if (pathLower.isEmpty()) {
            return;
        }
        String pathOnly = pathLower;
        int cut = indexOfAny(pathOnly, '?', '#');
        if (cut >= 0) {
            pathOnly = pathOnly.substring(0, cut);
        }
        for (String ext : RISKY_EXTENSIONS) {
            if (pathOnly.endsWith("." + ext)) {
                ind.add(new Indicator("Links to a program file (." + ext + ")",
                        "Opening or running such a file can install malware. GuardianEye never downloads it.",
                        15, Severity.HIGH));
                break;
            }
        }
        for (String ext : ARCHIVE_EXTENSIONS) {
            if (pathOnly.endsWith("." + ext)) {
                ind.add(new Indicator("Links to an archive file (." + ext + ")",
                        "Archives are often used to carry malware past email filters.", 8, Severity.LOW));
                break;
            }
        }
        if (pathOnly.matches(".*\\.(pdf|docx?|xlsx?|jpg|png|txt)\\.(exe|scr|js|vbs|bat|cmd|com|hta)$")) {
            ind.add(new Indicator("Double file extension",
                    "A name like invoice.pdf.exe pretends to be a document while being a program.",
                    20, Severity.HIGH));
        }
        if (pathLower.contains("http://") || pathLower.contains("https://") || pathLower.contains("http%3a")
                || pathLower.contains("https%3a")) {
            ind.add(new Indicator("Contains another web address",
                    "A link inside a link is typical of redirects that send you somewhere else.", 15, Severity.MEDIUM));
        }
        long encoded = PERCENT.matcher(pathLower).results().count();
        if (encoded >= 6) {
            ind.add(new Indicator("Heavy percent-encoding (" + encoded + " encoded characters)",
                    "Encoding is used to disguise what a link contains.", 8, Severity.LOW));
        }
        boolean oddChars = pathLower.chars().anyMatch(c -> "<>\"{}|^`".indexOf(c) >= 0);
        if (oddChars) {
            ind.add(new Indicator("Unusual characters in the link",
                    "Characters like < > \" { } | are normally encoded; raw ones are suspicious.", 10, Severity.MEDIUM));
        } else if (pathLower.chars().anyMatch(c -> c > 127)) {
            ind.add(new Indicator("Non-English characters in the path",
                    "Unusual in normal links.", 5, Severity.LOW));
        }
    }

    private void keywordRules(List<Indicator> ind, String host, String pathLower) {
        List<String> inHost = new ArrayList<>();
        List<String> inPath = new ArrayList<>();
        for (String k : KEYWORDS) {
            if (host.contains(k)) {
                inHost.add(k);
            } else if (pathLower.contains(k)) {
                inPath.add(k);
            }
        }
        if (!inHost.isEmpty()) {
            ind.add(new Indicator("Suspicious words in the domain: " + String.join(", ", inHost),
                    "Attack sites often put words like these in the domain to sound official.",
                    Math.min(24, inHost.size() * 8), inHost.size() >= 2 ? Severity.MEDIUM : Severity.LOW));
        }
        if (!inPath.isEmpty()) {
            ind.add(new Indicator("Suspicious words in the path: " + String.join(", ", inPath),
                    "Common on legitimate sites too, so only a small signal on its own.",
                    Math.min(9, inPath.size() * 3), Severity.LOW));
        }
    }

    // ------------------------------------------------------------------ helpers

    /** True when {@code token} is a label (or a hyphen-separated part) of the host. */
    private static boolean partsMention(String host, String token) {
        for (String label : host.split("\\.")) {
            for (String part : label.split("-")) {
                if (part.equals(token)) {
                    return true;
                }
                if (token.length() >= 6 && (part.startsWith(token) || part.endsWith(token))) {
                    return true;
                }
                for (String affix : BRAND_AFFIXES) {
                    if (part.equals(token + affix) || part.equals(affix + token)) {
                        return true; // e.g. appleid, paypalsecure, mygoogle
                    }
                }
            }
        }
        return false;
    }

    /** Undoes common look-alike tricks: paypa1 -> paypal, rnicrosoft -> microsoft, g00gle -> google. */
    private static String lookAlikeNormalize(String s) {
        String t = s.replace("rn", "m").replace("vv", "w");
        StringBuilder sb = new StringBuilder();
        for (char c : t.toCharArray()) {
            sb.append(switch (c) {
                case '0' -> 'o';
                case '1' -> 'l';
                case '3' -> 'e';
                case '4' -> 'a';
                case '5' -> 's';
                case '7' -> 't';
                case '-' -> '\0';
                default -> c;
            });
        }
        return sb.toString().replace("\0", "");
    }

    private static boolean mixedScripts(String host) {
        Set<Character.UnicodeScript> scripts = new LinkedHashSet<>();
        host.codePoints().filter(Character::isLetter).forEach(cp -> scripts.add(Character.UnicodeScript.of(cp)));
        return scripts.size() > 1;
    }

    private static int indexOfAny(String s, char a, char b) {
        int i = s.indexOf(a);
        int j = s.indexOf(b);
        return i < 0 ? j : j < 0 ? i : Math.min(i, j);
    }

    private static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }
}
