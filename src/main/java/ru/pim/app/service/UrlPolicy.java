package ru.pim.app.service;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.util.Arrays;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class UrlPolicy {
    public URI validateHttpUrl(String value) {
        URI uri = canonicalHttpUrl(value);
        requirePublicHost(uri.getHost());
        return uri;
    }

    public URI canonicalHttpUrl(String value) {
        URI uri;
        try { uri = URI.create(value).normalize(); }
        catch (RuntimeException ex) { throw new IllegalArgumentException("Enter a valid website URL"); }
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https")) || uri.getHost() == null)
            throw new IllegalArgumentException("Only absolute HTTP or HTTPS URLs are allowed");
        if (uri.getUserInfo() != null) throw new IllegalArgumentException("Credentials must be configured in the access profile, not in the URL");
        String raw = uri.toString(); int fragment = raw.indexOf('#');
        uri = URI.create(fragment >= 0 ? raw.substring(0, fragment) : raw).normalize();
        if (hasSensitiveQuery(uri.getRawQuery())) throw new IllegalArgumentException("Do not include credentials in a URL; configure an access profile instead");
        if (!isSafeReadUrl(uri.toString())) throw new IllegalArgumentException("URLs for logout, deletion or other state-changing actions are not scanned");
        return uri;
    }

    public boolean isSafeReadUrl(String value) {
        try {
            URI uri=URI.create(value);String path=uri.getPath()==null?"":uri.getPath().toLowerCase(java.util.Locale.ROOT);
            if(path.matches("(?s).*(?:^|/)(?:logout|log-out|signout|sign-out|delete|remove|destroy|unsubscribe|exit)(?:/|$).*"))return false;
            String query=uri.getRawQuery();if(query!=null)for(String pair:query.split("&")){String[] parts=pair.split("=",2);String key=java.net.URLDecoder.decode(parts[0],java.nio.charset.StandardCharsets.UTF_8).toLowerCase(java.util.Locale.ROOT);String val=parts.length<2?"":java.net.URLDecoder.decode(parts[1],java.nio.charset.StandardCharsets.UTF_8).toLowerCase(java.util.Locale.ROOT);if(List.of("logout","signout","delete","remove","unsubscribe","destroy").contains(key)||key.equals("action")&&List.of("logout","delete","remove","destroy").contains(val))return false;}
            return true;
        }catch(Exception ex){return false;}
    }

    public void requirePublicHost(String host) {
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            if (addresses.length == 0 || Arrays.stream(addresses).anyMatch(a -> !isPublic(a)))
                throw new IllegalArgumentException("Target resolves to a private, local, or reserved IP address");
        } catch (java.net.UnknownHostException ex) {
            throw new IllegalArgumentException("Target host could not be resolved");
        }
    }

    public boolean isSameHost(String left, String right) {
        try { return URI.create(left).getHost() != null && URI.create(right).getHost() != null
                && URI.create(left).getHost().equalsIgnoreCase(URI.create(right).getHost()); }
        catch (RuntimeException ex) { return false; }
    }

    public boolean isSameOrigin(String left, String right) {
        try {
            URI a = URI.create(left), b = URI.create(right);
            int ap = a.getPort() >= 0 ? a.getPort() : ("https".equalsIgnoreCase(a.getScheme()) ? 443 : 80);
            int bp = b.getPort() >= 0 ? b.getPort() : ("https".equalsIgnoreCase(b.getScheme()) ? 443 : 80);
            return a.getScheme() != null && a.getScheme().equalsIgnoreCase(b.getScheme())
                    && a.getHost() != null && a.getHost().equalsIgnoreCase(b.getHost()) && ap == bp;
        } catch (RuntimeException ex) { return false; }
    }

    private boolean isPublic(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) return false;
        byte[] b = address.getAddress();
        if (address instanceof Inet4Address) {
            int a = b[0] & 255, c = b[1] & 255, d = b[2] & 255;
            return !(a == 0 || a == 10 || a == 127 || (a == 100 && c >= 64 && c <= 127)
                    || (a == 169 && c == 254) || (a == 172 && c >= 16 && c <= 31)
                    || (a == 192 && c == 168) || (a == 192 && c == 0) || (a == 192 && c == 88 && d == 99)
                    || (a == 198 && (c == 18 || c == 19 || c == 51))
                    || (a == 203 && c == 0 && d == 113) || a >= 224);
        }
        if (address instanceof Inet6Address) {
            int first = b[0] & 255, second = b[1] & 255, third = b[2] & 255;
            return !(first == 0xff || (first & 0xfe) == 0xfc
                    || (first == 0x20 && second == 0x01 && third <= 1)
                    || (first == 0x20 && second == 0x01 && third == 0x0d && (b[3] & 255) == 0xb8)
                    || (first == 0x20 && second == 0x02));
        }
        return false;
    }

    public String redactSensitiveUrl(String value) {
        try {
            URI uri = URI.create(value); String query = uri.getRawQuery();
            StringBuilder result = new StringBuilder();
            if (uri.getScheme() != null) result.append(uri.getScheme()).append(':');
            if (uri.getHost() != null) {
                result.append("//"); String host = uri.getHost();
                if (host.contains(":")) result.append('[').append(host).append(']'); else result.append(host);
                if (uri.getPort() >= 0) result.append(':').append(uri.getPort());
            }
            if (uri.getRawPath() != null) result.append(uri.getRawPath());
            if (query != null) {
                result.append('?'); boolean first = true;
                for (String part : query.split("&", -1)) {
                    if (!first) result.append('&'); first = false;
                    int equals = part.indexOf('='); String key = equals < 0 ? part : part.substring(0, equals);
                    String decoded = java.net.URLDecoder.decode(key, java.nio.charset.StandardCharsets.UTF_8).toLowerCase(java.util.Locale.ROOT);
                    result.append(key);
                    if (equals >= 0) result.append('=').append(isSensitiveParameter(decoded) ? "%5BREDACTED%5D" : part.substring(equals + 1));
                }
            }
            return result.toString();
        } catch (Exception ex) { return value == null ? "" : value.replaceAll("[?#].*$", ""); }
    }

    private boolean hasSensitiveQuery(String query) {
        if (query == null) return false;
        try {
            for (String part : query.split("&")) {
                String key = part.contains("=") ? part.substring(0, part.indexOf('=')) : part;
                String decoded = java.net.URLDecoder.decode(key, java.nio.charset.StandardCharsets.UTF_8).toLowerCase(java.util.Locale.ROOT);
                if (isSensitiveParameter(decoded)) return true;
            }
            return false;
        } catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Malformed URL query"); }
    }
    private boolean isSensitiveParameter(String name) {
        return name.matches("(?:access[_-])?token|api[_-]?key|secret|password|passwd|authorization|auth|code|session(?:id)?|signature|sig");
    }
}
