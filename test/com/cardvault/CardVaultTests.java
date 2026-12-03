package com.cardvault;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

public final class CardVaultTests {
    static int passed = 0, failed = 0;
    static final List<String> failures = new ArrayList<>();
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; failures.add(name); System.out.println("FAIL " + name); }
    }
    static void checkEq(String name, Object a, Object b) { check(name + " [" + a + " == " + b + "]", Objects.equals(a, b)); }

    static final String CRED = "test-service-credential";
    static String base;

    record Resp(int statusCode, String body) {}

    // HTTP client via curl subprocess: this sandbox blocks TCP connections
    // originated by the JVM itself, while curl to loopback is permitted.
    // The server under test is still exercised over real HTTP end to end.
    static Resp req(String method, String path, String bodyJson, String cred) throws Exception {
        List<String> cmd = new ArrayList<>(List.of("curl", "-s", "-X", method, base + path,
                "-H", "Content-Type: application/json", "-w", "\n%{http_code}"));
        if (cred != null) { cmd.add("-H"); cmd.add("X-Service-Credential: " + cred); }
        if (bodyJson != null) { cmd.add("-d"); cmd.add(bodyJson); }
        var proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!proc.waitFor(15, TimeUnit.SECONDS)) { proc.destroyForcibly(); throw new IllegalStateException("curl timed out"); }
        int nl = out.lastIndexOf('\n');
        int status = Integer.parseInt(out.substring(nl + 1).trim());
        return new Resp(status, out.substring(0, nl));
    }

    public static void main(String[] args) throws Exception {
        // --- Unit: Luhn ---
        check("luhn valid 4111111111111111", Luhn.isValid("4111111111111111"));
        check("luhn valid 4242424242424242", Luhn.isValid("4242424242424242"));
        check("luhn invalid 4111111111111112", !Luhn.isValid("4111111111111112"));
        check("luhn invalid letters", !Luhn.isValid("4111abcd11111111"));
        check("luhn invalid too short", !Luhn.isValid("411111"));
        checkEq("masked PAN first6/last4 only", Luhn.mask("4111111111111111"), "411111******1111");

        // --- Integration over real HTTP ---
        var service = new TokenService("test-hmac-key");
        var server = new CardVaultServer(service, CRED);
        server.start(0);
        base = "http://127.0.0.1:" + server.port();
        try {
            var health = req("GET", "/health", null, null);
            checkEq("health 200", health.statusCode(), 200);

            var t1 = req("POST", "/v1/tokens", "{\"pan\":\"4111111111111111\",\"merchantId\":\"merch_a\"}", null);
            checkEq("tokenize valid PAN 201", t1.statusCode(), 201);
            String tok1 = Json.str(t1.body(), "token");
            check("token format tok_+24 chars", tok1 != null && tok1.startsWith("tok_") && tok1.length() == 28);
            check("tokenize response has masked PAN, not full PAN",
                    t1.body().contains("411111******1111") && !t1.body().contains("4111111111111111"));

            var bad = req("POST", "/v1/tokens", "{\"pan\":\"4111111111111112\",\"merchantId\":\"merch_a\"}", null);
            checkEq("tokenize invalid PAN rejected 400", bad.statusCode(), 400);

            var t2 = req("POST", "/v1/tokens", "{\"pan\":\"4111111111111111\",\"merchantId\":\"merch_a\"}", null);
            checkEq("idempotent retokenize returns same token", Json.str(t2.body(), "token"), tok1);

            var t3 = req("POST", "/v1/tokens", "{\"pan\":\"4111111111111111\",\"merchantId\":\"merch_b\"}", null);
            String tokOther = Json.str(t3.body(), "token");
            check("different merchant = different token", tokOther != null && !tokOther.equals(tok1));

            var noCred = req("POST", "/v1/detokenize", "{\"token\":\"" + tok1 + "\",\"purpose\":\"charge\"}", null);
            checkEq("detokenize without credential rejected 401", noCred.statusCode(), 401);
            check("detokenize without credential does not leak PAN", !noCred.body().contains("4111111111111111"));
            var wrongCred = req("POST", "/v1/detokenize", "{\"token\":\"" + tok1 + "\",\"purpose\":\"charge\"}", "wrong");
            checkEq("detokenize with wrong credential rejected 401", wrongCred.statusCode(), 401);

            var noPurpose = req("POST", "/v1/detokenize", "{\"token\":\"" + tok1 + "\"}", CRED);
            checkEq("detokenize without purpose rejected 400", noPurpose.statusCode(), 400);

            int auditBefore = service.auditLog().size();
            var d1 = req("POST", "/v1/detokenize", "{\"token\":\"" + tok1 + "\",\"purpose\":\"charge\"}", CRED);
            checkEq("detokenize with credential 200", d1.statusCode(), 200);
            checkEq("detokenize returns original PAN", Json.str(d1.body(), "pan"), "4111111111111111");
            checkEq("audit entry created per detokenize", service.auditLog().size(), auditBefore + 1);
            var d2 = req("POST", "/v1/detokenize", "{\"token\":\"" + tok1 + "\",\"purpose\":\"refund\"}", CRED);
            checkEq("second detokenize adds another audit entry", service.auditLog().size(), auditBefore + 2);

            var auditResp = req("GET", "/v1/audit", null, CRED);
            checkEq("audit endpoint 200 with credential", auditResp.statusCode(), 200);
            check("PAN never appears in audit log output", !auditResp.body().contains("4111111111111111"));
            check("audit log contains masked PAN", auditResp.body().contains("411111******1111"));
            var auditNoCred = req("GET", "/v1/audit", null, null);
            checkEq("audit endpoint without credential 401", auditNoCred.statusCode(), 401);

            // Expiry: ttl 1s, wait, then detokenize must fail
            var exp = req("POST", "/v1/tokens", "{\"pan\":\"4242424242424242\",\"merchantId\":\"merch_a\",\"ttlSeconds\":1}", null);
            String expTok = Json.str(exp.body(), "token");
            Thread.sleep(1200);
            var expDetok = req("POST", "/v1/detokenize", "{\"token\":\"" + expTok + "\",\"purpose\":\"charge\"}", CRED);
            checkEq("expired token cannot detokenize 410", expDetok.statusCode(), 410);

            // Revocation
            var del = req("DELETE", "/v1/tokens/" + tokOther, null, CRED);
            checkEq("revoke (DELETE) 200", del.statusCode(), 200);
            var revokedDetok = req("POST", "/v1/detokenize", "{\"token\":\"" + tokOther + "\",\"purpose\":\"charge\"}", CRED);
            checkEq("revoked token cannot detokenize 403", revokedDetok.statusCode(), 403);
            check("revoked detokenize does not leak PAN", !revokedDetok.body().contains("4111111111111111"));

            // Concurrency: 16 threads tokenize same PAN+merchant -> exactly one distinct token
            int n = 16;
            var pool = Executors.newFixedThreadPool(n);
            var latch = new CountDownLatch(1);
            List<Future<String>> futs = new ArrayList<>();
            for (int i = 0; i < n; i++) futs.add(pool.submit(() -> {
                latch.await();
                var r = req("POST", "/v1/tokens", "{\"pan\":\"5500005555555559\",\"merchantId\":\"merch_conc\"}", null);
                return Json.str(r.body(), "token");
            }));
            latch.countDown();
            Set<String> distinct = new HashSet<>();
            for (var f : futs) distinct.add(f.get(15, TimeUnit.SECONDS));
            pool.shutdown();
            checkEq("concurrent tokenize of same PAN yields one token (16 threads)", distinct.size(), 1);
            check("concurrent token is well-formed", distinct.iterator().next() != null && distinct.iterator().next().startsWith("tok_"));
        } finally {
            server.stop();
        }

        System.out.println("\nRESULT: " + passed + " passed, " + failed + " failed, " + (passed + failed) + " total");
        if (failed > 0) { System.out.println("Failures: " + failures); System.exit(1); }
    }
}
