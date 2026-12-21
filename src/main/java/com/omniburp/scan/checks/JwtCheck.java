package com.omniburp.scan.checks;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.omniburp.jwt.Jwt;
import com.omniburp.jwt.JwtAttacks;
import com.omniburp.model.Endpoint;
import com.omniburp.scan.Exchange;
import com.omniburp.scan.Finding;
import com.omniburp.scan.OptionSpec;
import com.omniburp.scan.Probes;
import com.omniburp.scan.ScanCheck;
import com.omniburp.scan.ScanContext;
import com.omniburp.util.Json;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * JWT weaknesses on endpoints whose captured request carries a token: signature not verified,
 * alg=none accepted, weak HMAC secret (offline dictionary), expired tokens accepted, missing exp.
 */
public class JwtCheck implements ScanCheck {
    @Override
    public String id() {
        return "jwt";
    }

    @Override
    public String name() {
        return "JWT attacks";
    }

    @Override
    public String category() {
        return "Authentication & tokens";
    }

    @Override
    public String description() {
        return "For requests carrying a JWT: tampered signature, alg=none (4 spellings), weak HMAC secret (offline, " + JwtAttacks.secrets().size()
                + "+ words), expired-token acceptance and missing exp.";
    }

    @Override
    public List<OptionSpec> options() {
        return List.of(
                OptionSpec.bool("crack", "Crack HMAC secret offline", true, null),
                OptionSpec.textarea("words", "Extra secrets (one per line)", "", "Tried before the built-in list"),
                OptionSpec.bool("active", "Send forged tokens", true, "Signature, alg=none and expiry probes"));
    }

    @Override
    public boolean appliesTo(Endpoint ep) {
        return ep.latest() != null && Jwt.TOKEN.matcher(ep.latest().request).find();
    }

    @Override
    public void run(ScanContext ctx) throws Exception {
        Set<String> cracked = new HashSet<>();
        Set<String> passive = new HashSet<>();
        for (Endpoint ep : ctx.targets()) {
            if (ctx.cancelled()) return;
            String raw = ep.latest().request;
            Matcher m = Jwt.TOKEN.matcher(raw);
            if (!m.find()) continue;
            String token = m.group();
            Jwt.Parts parts;
            try {
                parts = Jwt.parse(token);
            } catch (RuntimeException e) {
                continue;
            }
            String where = Jwt.locate(raw, token);
            if (passive.add(token)) passiveChecks(ctx, ep, parts, where);
            String secret = null;
            if (ctx.optBool("crack", true) && parts.alg().toUpperCase(Locale.ROOT).startsWith("HS")) {
                secret = Jwt.crack(token, JwtAttacks.candidates(ctx.optText("words", "")), 200_000);
                if (secret != null && cracked.add(token)) {
                    ctx.finding(Finding.of("high", "Weak JWT HMAC secret").endpoint(ep).at(where, null).confidence("certain")
                            .evidence("secret = \"" + secret + "\" (" + parts.alg() + ")")
                            .detail("The token's HMAC secret is in a dictionary of common secrets, so anyone can forge tokens with arbitrary "
                                    + "claims (other users, admin roles). Use the JWT tool to re-sign modified claims.")
                            .remediation("Use a long random secret (≥ 256 bits) from a secret store, or switch to asymmetric signing; rotate the key.")
                            .extra("secret", secret));
                }
            }
            if (ctx.optBool("active", true)) active(ctx, ep, raw, token, parts, where, secret);
            ctx.progress();
        }
    }

    private void passiveChecks(ScanContext ctx, Endpoint ep, Jwt.Parts p, String where) {
        if (p.payload().isObject() && !p.payload().has("exp")) {
            ctx.finding(Finding.of("low", "JWT without expiration").endpoint(ep).at(where, null).confidence("certain")
                    .evidence("claims: " + Json.write(p.payload()))
                    .detail("The token has no exp claim and stays valid until the signing key changes.")
                    .remediation("Issue short-lived tokens with an exp claim and use refresh tokens."));
        }
        if (p.alg().equalsIgnoreCase("none")) {
            ctx.finding(Finding.of("high", "Unsigned JWT (alg=none) used by the client").endpoint(ep).at(where, null).confidence("certain")
                    .evidence(p.token()).detail("The application itself issues unsigned tokens.")
                    .remediation("Always sign tokens and reject alg=none."));
        }
    }

    private void active(ScanContext ctx, Endpoint ep, String raw, String token, Jwt.Parts p, String where, String secret) throws Exception {
        Exchange base = ctx.send(ep, raw);
        if (!base.success()) {
            ctx.log(ep.method + " " + ep.path + ": baseline with the captured token returned " + base.status() + " — token probes skipped");
            return;
        }
        Exchange without = ctx.send(ep, raw.replace(token, ""));
        if (accepted(base, without)) {
            ctx.log(ep.method + " " + ep.path + ": the endpoint answers the same without the token — not enforced, probes skipped");
            return;
        }
        String tampered = p.headerB64() + "." + p.payloadB64() + "." + Jwt.b64(new byte[32]);
        Exchange x = ctx.send(ep, raw.replace(token, tampered));
        if (accepted(base, x)) {
            ctx.finding(Finding.of("critical", "JWT signature is not verified").endpoint(ep).at(where, tampered).confidence("firm")
                    .evidence("Token with a zeroed signature accepted (status " + x.status() + ", same response as the valid token)")
                    .detail("The server decodes the token without verifying its signature, so any claim (user id, role) can be forged.")
                    .remediation("Verify the signature with a fixed algorithm allow-list before trusting any claim.")
                    .exchange(x));
            return;
        }
        for (String alg : new String[]{"none", "None", "NONE", "nOnE"}) {
            ObjectNode h = p.header().deepCopy();
            h.put("alg", alg);
            String forged = Jwt.b64(Json.write(h)) + "." + p.payloadB64() + ".";
            Exchange n = ctx.send(ep, raw.replace(token, forged));
            if (accepted(base, n)) {
                ctx.finding(Finding.of("critical", "JWT alg=none accepted").endpoint(ep).at(where, forged).confidence("firm")
                        .evidence("Unsigned token with alg \"" + alg + "\" accepted (status " + n.status() + ")")
                        .detail("The verifier trusts the alg header and accepts unsigned tokens, so any claim can be forged.")
                        .remediation("Pin the expected algorithm(s) on the server and reject none.")
                        .exchange(n));
                break;
            }
        }
        if (secret != null && p.payload().isObject()) {
            ObjectNode claims = ((ObjectNode) p.payload()).deepCopy();
            long now = Instant.now().getEpochSecond();
            claims.put("exp", now - 7 * 24 * 3600);
            if (claims.has("iat")) claims.put("iat", now - 8 * 24 * 3600);
            String expired = Jwt.sign(p.header(), claims, p.alg(), secret, false);
            Exchange e = ctx.send(ep, raw.replace(token, expired));
            if (accepted(base, e)) {
                ctx.finding(Finding.of("medium", "Expired JWT accepted").endpoint(ep).at(where, expired).confidence("firm")
                        .evidence("Token re-signed with exp one week in the past was accepted (status " + e.status() + ")")
                        .detail("The exp claim is not enforced, so stolen tokens never expire.")
                        .remediation("Validate exp (and nbf) on every request with a small clock skew.")
                        .exchange(e));
            }
        }
    }

    /** Accepted = success status and essentially the same response as with the valid token. */
    private static boolean accepted(Exchange base, Exchange x) {
        return x.ok() && x.success() && x.status() == base.status() && Probes.similarity(base, x) >= 0.85;
    }
}
