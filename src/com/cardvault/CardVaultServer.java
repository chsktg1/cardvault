package com.cardvault;

import com.sun.net.httpserver.*;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

public final class CardVaultServer {
    private final TokenService service;
    private final String credential;
    private HttpServer server;

    public CardVaultServer(TokenService service, String credential) {
        this.service = service;
        this.credential = credential == null || credential.isBlank() ? "demo-service-credential" : credential;
    }

    public void start(int port) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/health", ex -> send(ex, 200, "{\"status\":\"UP\",\"service\":\"cardvault\"}"));
        server.createContext("/v1/tokens", this::tokens);
        server.createContext("/v1/detokenize", this::detokenize);
        server.createContext("/v1/audit", this::audit);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
    }
    public int port() { return server.getAddress().getPort(); }
    public void stop() { if (server != null) server.stop(0); }

    private boolean authed(HttpExchange ex) {
        String h = ex.getRequestHeaders().getFirst("X-Service-Credential");
        return credential.equals(h);
    }
    private static String body(HttpExchange ex) throws IOException {
        return new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }
    private static void send(HttpExchange ex, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }
    private static String err(String m) { return "{\"error\":\"" + Json.escape(m) + "\"}"; }

    private void tokens(HttpExchange ex) throws IOException {
        try {
            String method = ex.getRequestMethod();
            if ("POST".equals(method) && "/v1/tokens".equals(ex.getRequestURI().getPath())) {
                String b = body(ex);
                var rec = service.tokenize(Json.str(b, "pan"), Json.str(b, "merchantId"), Json.num(b, "ttlSeconds"));
                send(ex, 201, "{\"token\":\"" + rec.token() + "\",\"maskedPan\":\"" + rec.maskedPan()
                        + "\",\"merchantId\":\"" + Json.escape(rec.merchantId()) + "\",\"expiresAt\":\"" + rec.expiresAt() + "\"}");
            } else if ("DELETE".equals(method) && ex.getRequestURI().getPath().startsWith("/v1/tokens/")) {
                if (!authed(ex)) { send(ex, 401, err("valid X-Service-Credential header required")); return; }
                String id = ex.getRequestURI().getPath().substring("/v1/tokens/".length());
                if (service.revoke(id)) send(ex, 200, "{\"token\":\"" + Json.escape(id) + "\",\"revoked\":true}");
                else send(ex, 404, err("token not found"));
            } else send(ex, 404, err("not found"));
        } catch (TokenService.VaultException e) { send(ex, e.status, err(e.getMessage())); }
    }

    private void detokenize(HttpExchange ex) throws IOException {
        if (!"POST".equals(ex.getRequestMethod())) { send(ex, 404, err("not found")); return; }
        if (!authed(ex)) {
            // Still audit the denied attempt via the service's purpose check path is not
            // appropriate here (no PAN lookup); return 401 without revealing anything.
            send(ex, 401, err("valid X-Service-Credential header required")); return;
        }
        try {
            String b = body(ex);
            var rec = service.detokenize(Json.str(b, "token"), Json.str(b, "purpose"));
            send(ex, 200, "{\"token\":\"" + rec.token() + "\",\"pan\":\"" + rec.pan()
                    + "\",\"maskedPan\":\"" + rec.maskedPan() + "\"}");
        } catch (TokenService.VaultException e) { send(ex, e.status, err(e.getMessage())); }
    }

    private void audit(HttpExchange ex) throws IOException {
        if (!authed(ex)) { send(ex, 401, err("valid X-Service-Credential header required")); return; }
        StringBuilder sb = new StringBuilder("{\"entries\":[");
        boolean first = true;
        for (var e : service.auditLog()) {
            if (!first) sb.append(',');
            first = false;
            sb.append("{\"id\":").append(e.id()).append(",\"at\":\"").append(e.at())
              .append("\",\"token\":\"").append(Json.escape(e.token()))
              .append("\",\"maskedPan\":\"").append(Json.escape(e.maskedPan()))
              .append("\",\"merchantId\":\"").append(Json.escape(e.merchantId()))
              .append("\",\"purpose\":\"").append(Json.escape(e.purpose()))
              .append("\",\"outcome\":\"").append(Json.escape(e.outcome())).append("\"}");
        }
        sb.append("]}");
        send(ex, 200, sb.toString());
    }

    public static void main(String[] args) throws Exception {
        String key = System.getenv().getOrDefault("CARDVAULT_HMAC_KEY", "demo-key-change-me");
        String cred = System.getenv().getOrDefault("CARDVAULT_SERVICE_CREDENTIAL", "demo-service-credential");
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        var srv = new CardVaultServer(new TokenService(key), cred);
        srv.start(port);
        System.out.println("CardVault listening on port " + srv.port());
    }
}
