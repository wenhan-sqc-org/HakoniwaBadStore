package badstore;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import io.vertx.core.http.Cookie;
import io.vertx.ext.web.RoutingContext;

public class CGI {
        /*
         * Secret key used to tamper-proof the SSOid / SupplierID session cookies.
         * Generated once per server instance so that forged or replayed cookies
         * from a previous run cannot be reused.
         */
        private static final SecureRandom RANDOM = new SecureRandom();
        private static final byte[] SESSION_SECRET = newSessionSecret();
        private static final String TEMP_PASSWORD_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        private static final String UTF_8 = "UTF-8";

        private static byte[] newSessionSecret() {
                byte[] key = new byte[32];
                RANDOM.nextBytes(key);
                return key;
        }

        /** Generates a random, unpredictable temporary password for new/reset accounts. */
        static String generateTempPassword() {
                StringBuilder builder = new StringBuilder(12);
                for (int i = 0; i < 12; i++) {
                        builder.append(TEMP_PASSWORD_CHARS.charAt(RANDOM.nextInt(TEMP_PASSWORD_CHARS.length())));
                }
                return builder.toString();
        }

        private static String encodeField(String value) {
                if (value == null) {
                        value = "";
                }
                try {
                        return URLEncoder.encode(value, UTF_8);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }

        private static String decodeField(String value) {
                try {
                        return URLDecoder.decode(value, UTF_8);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }

        private static String hmac(String data) {
                try {
                        Mac mac = Mac.getInstance("HmacSHA256");
                        mac.init(new SecretKeySpec(SESSION_SECRET, "HmacSHA256"));
                        byte[] out = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
                        return Base64.getUrlEncoder().withoutPadding().encodeToString(out);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }

        private static boolean constantTimeEquals(String a, String b) {
                if (a == null || b == null) {
                        return false;
                }
                return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
        }

        /**
         * Builds a tamper-proof session token out of the given fields. Each field is
         * URL-encoded before being joined with ':' so that a value containing a
         * literal colon (for example a user-supplied full name) cannot be confused
         * with a field separator, and the whole payload is signed with a per-server
         * secret so the client cannot forge or alter any of the fields.
         */
        protected static String signSession(String... fields) {
                StringBuilder payload = new StringBuilder();
                for (int i = 0; i < fields.length; i++) {
                        if (i > 0) {
                                payload.append(':');
                        }
                        payload.append(encodeField(fields[i]));
                }
                String payloadB64 = Base64.getEncoder().encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));
                return payloadB64 + "." + hmac(payloadB64);
        }

        /**
         * Validates and decodes a session token produced by {@link #signSession}.
         * Returns an empty array if the token is missing, malformed or has been
         * tampered with.
         */
        protected static String[] verifySession(String token) {
                if (token == null) {
                        return new String[0];
                }
                int dot = token.lastIndexOf('.');
                if (dot < 0) {
                        return new String[0];
                }
                String payloadB64 = token.substring(0, dot);
                String signature = token.substring(dot + 1);
                if (!constantTimeEquals(hmac(payloadB64), signature)) {
                        return new String[0];
                }
                try {
                        String payload = new String(Base64.getDecoder().decode(payloadB64), StandardCharsets.UTF_8);
                        String[] rawParts = payload.split(":", -1);
                        String[] result = new String[rawParts.length];
                        for (int i = 0; i < rawParts.length; i++) {
                                result[i] = decodeField(rawParts[i]);
                        }
                        return result;
                } catch (Exception e) {
                        return new String[0];
                }
        }

        /** Reads and validates the SSOid cookie, returning {email, passwd, fullname, role} or an empty array. */
        protected static String[] currentSession(RoutingContext context) {
                Cookie cookie = context.getCookie("SSOid");
                if (cookie == null) {
                        return new String[0];
                }
                String[] session = verifySession(cookie.getValue());
                if (session.length != 4) {
                        return new String[0];
                }
                return session;
        }

        /** Returns true only if the caller has a validly-signed, non-forged administrator session. */
        protected static boolean isAdmin(RoutingContext context) {
                String[] session = currentSession(context);
                return session.length == 4 && "A".equals(session[3]);
        }


        private String createJjavascript(Map<String, String> ref) {
                StringBuilder builder = new StringBuilder();
                builder.append("<script type=\"text/javascript\">\n");
                builder.append("//<![CDATA[\n");

                BufferedReader reader = null;
                try {
                        InputStream is = getClass().getResourceAsStream("ajax_common.js");
                        reader = new BufferedReader(new InputStreamReader(is));
                        String line;
                        while ((line = reader.readLine()) != null) {
                                builder.append(line);
                        }
                } catch (IOException e) {
                        e.printStackTrace();
                } finally {
                        try {
                                if (reader != null)
                                        reader.close();
                        } catch (IOException ex) {
                                ex.printStackTrace();
                        }
                }

                for (Map.Entry<String, String> entry : ref.entrySet()) {
                        String funcName = entry.getKey();
                        String url = entry.getValue();
                        if (url.contains("?")) {
                                url = url + "&";
                        } else {
                                url = url + "?";
                        }
                        builder.append("function " + funcName + "() {");
                        builder.append("          var args = " + funcName + ".arguments;");
                        builder.append("          for( var i=0; i<args[0].length;i++ ) {");
                        builder.append("            args[0][i] = fnsplit(args[0][i]);");
                        builder.append("          }");
                        builder.append("          var l = ajax.length;");
                        builder.append("          ajax[l]= new pjx(args,\"" + funcName + "\",args[2]);");
                        builder.append("          ajax[l].url = \"" + url + "\" + ajax[l].url;");
                        builder.append("          ajax[l].send2perl();");
                        builder.append("        }");
                }
                builder.append("\n//]]>");
                builder.append("</script>");

                return builder.toString();
        }

        String ajaxHeader(Map<String, String> ref) {
                StringBuilder builder = new StringBuilder();
                String javascript = createJjavascript(ref);
                BufferedReader reader = null;
                try {
                        InputStream is = getClass().getResourceAsStream("header.txt");
                        reader = new BufferedReader(new InputStreamReader(is));
                        String line;
                        while ((line = reader.readLine()) != null) {
                                builder.append(line);
                                builder.append("\n");
                                if (line.equals("  <head>")) {
                                        builder.append(javascript);
                                }
                        }
                } catch (IOException e) {
                        e.printStackTrace();
                } finally {
                        try {
                                if (reader != null)
                                        reader.close();
                        } catch (IOException ex) {
                                ex.printStackTrace();
                        }
                }
                return builder.toString();
        }

        String header() {
                BufferedReader reader = null;
                StringBuilder builder = new StringBuilder();
                try {
                        InputStream is = getClass().getResourceAsStream("header.txt");
                        reader = new BufferedReader(new InputStreamReader(is));
                        String line;
                        while ((line = reader.readLine()) != null) {
                                builder.append(line);
                                builder.append("\n");
                        }
                } catch (IOException e) {
                        e.printStackTrace();
                } finally {
                        try {
                                if (reader != null)
                                        reader.close();
                        } catch (IOException ex) {
                                ex.printStackTrace();
                        }
                }
                return builder.toString();
        }

        String footer() {
                BufferedReader reader = null;
                StringBuilder builder = new StringBuilder();
                try {
                        InputStream is = getClass().getResourceAsStream("footer.txt");
                        reader = new BufferedReader(new InputStreamReader(is));
                        String line;
                        while ((line = reader.readLine()) != null) {
                                builder.append(line);
                                builder.append("\n");
                        }
                } catch (IOException e) {
                        e.printStackTrace();
                } finally {
                        try {
                                if (reader != null)
                                        reader.close();
                        } catch (IOException ex) {
                                ex.printStackTrace();
                        }
                }
                return builder.toString();
        }

        static String start_html(String title) {
                StringBuilder builder = new StringBuilder();
                builder.append("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML//EN\">\n<HTML><HEAD><TITLE>");
                builder.append(title);
                builder.append("</TITLE>\n</HEAD><BODY>");
                return builder.toString();
        }

        static String start_html(String title, String script) {
                StringBuilder builder = new StringBuilder();
                builder.append("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML//EN\">\n<HTML><HEAD><TITLE>");
                builder.append(title);
                builder.append("</TITLE>\n");
                builder.append("<SCRIPT LANGUAGE=\"JavaScript\" SRC=\"");
                builder.append(script);
                builder.append("\"></SCRIPT>");
                builder.append("</HEAD><BODY>");
                return builder.toString();
        }

        static String end_html() {
                return "</BODY></HTML>";
        }

        static String comment(String str) {
                return "<!-- " + str + " -->";
        }

        static String h1(String str) {
                return "<H1>" + str + "</H1>";
        }

        static String h2(String str) {
                return "<H2>" + str + "</H2>";
        }

        static String h3(String str) {
                return "<H3>" + str + "</H3>";
        }

        static String start_form(String action) {
                return "<FORM METHOD=\"POST\" ACTION=\"" + action + "\" ENCTYPE=\"application/x-www-form-urlencoded\">\n";
        }

        static String start_form(String action, String onSubmit) {
                return "<FORM METHOD=\"POST\" ACTION=\"" + action
                                + "\" ENCTYPE=\"application/x-www-form-urlencoded\" ONSUBMIT=\"" + onSubmit + "\">\n";
        }

        static String tr(String... args) {
                StringBuilder builder = new StringBuilder();
                builder.append("<tr>");
                for (String str : args) {
                        builder.append(str);
                }
                builder.append("</tr>");
                return builder.toString();
        }

        static String th(String str) {
                return "<th>" + str + "</th>";
        }

        static String td(String str) {
                return "<td>" + str + "</td>";
        }

        static String td(String attr, String str) {
                return "<td " + attr + ">" + str + "</td>";
        }

        static String submit(String str) {
                return "<INPUT TYPE=\"submit\" NAME=\"" + str + "\" VALUE=\"" + str + "\">";
        }

        static String submit(String name, String value) {
                return "<INPUT TYPE=\"submit\" NAME=\"" + name + "\" VALUE=\"" + value + "\">";
        }

        static String hidden(String name, String value) {
                return "<INPUT TYPE=\"hidden\" NAME=\"" + name + "\" VALUE=\"" + value + "\">";
        }

        static String reset() {
                return "<INPUT TYPE=\"reset\">";
        }

        static String end_form() {
                return "</FORM>";
        }

        static String hr() {
                return "<hr>";
        }

        static String br() {
                return "<br>";
        }

        static String p() {
                return "<P>";
        }

        static String font(String face, int size, String value) {
                return "<FONT FACE=\"" + face + "\" SIZE=\"" + Integer.toString(size) + "\">" + value + "</FONT>";
        }

        static String popup_menu(String name, String[] labels) {
                StringBuilder builder = new StringBuilder();
                builder.append("<SELECT NAME=\"" + name + "\">\n");
                for (String label : labels) {
                        builder.append("<OPTION  VALUE=\"" + label + "\">" + label + "\n");
                }
                builder.append("</SELECT>\n");
                return builder.toString();
        }

        static String textfield(String name, int size) {
                return "<INPUT TYPE=\"text\" NAME=\"" + name + "\"  SIZE=" + Integer.toString(size) + ">";
        }

        static String textfield(String name, int size, int maxlength) {
                return "<INPUT TYPE=\"text\" NAME=\"" + name + "\"  SIZE=" + Integer.toString(size) + " MAXLENGTH="
                                + Integer.toString(maxlength) + ">";
        }

        static String b(String str) {
                return "<B>" + str + "</B>";
        }

        static String password_field(String name, int size, int maxlength) {
                return "<INPUT TYPE=\"password\" NAME=\"" + name + "\"  SIZE=" + Integer.toString(size) + " MAXLENGTH="
                                + Integer.toString(maxlength) + ">";
        }

        static String start_multipart_form(String action) {
                return "<FORM METHOD=\"POST\" ACTION=\"" + action + "\" ENCTYPE=\"multipart/form-data\">\n";
        }

        static String filefield(String name, int size) {
                return "<INPUT TYPE=\"file\" NAME=\"" + name + "\"  SIZE=" + Integer.toString(size) + ">";
        }

        static String simple_escape(String str) {
                if (str == null) {
                        return null;
                }
                return str.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll("\"", "&quot;");
        }
        
        static String url_encode(String str) {
                try {
                        return URLEncoder.encode(str, UTF_8).replaceAll("\\+", "%20").replaceAll("\\*", "%2A");
                }catch(Exception e) {
                        throw new RuntimeException(e);
                }
        }
}
