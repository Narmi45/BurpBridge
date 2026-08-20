package burpbridge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.*;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.*;
import burp.api.montoya.repeater.Repeater;
import burp.api.montoya.organizer.Organizer;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.logging.Logging;

import javax.swing.*;
import java.awt.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class BurpBridgeExtension implements BurpExtension {

    // ── Configuration ──────────────────────────────────────────────────
    private static final String VERSION = "2.0.0";
    private static final int LISTEN_PORT = 8099;
    private static final String LISTEN_HOST = "127.0.0.1";
    private static final String HEADER_CASE = "X-BB-Case";
    private static final String HEADER_EXPECT = "X-BB-Expect";

    // Color map: edit these to retune highlighting without touching logic
    private static final HighlightColor COLOR_EXPECTED = HighlightColor.GREEN;
    private static final HighlightColor COLOR_AUTH_FAIL = HighlightColor.RED;
    private static final HighlightColor COLOR_SERVER_ERROR = HighlightColor.MAGENTA;
    private static final HighlightColor COLOR_UNEXPECTED = HighlightColor.ORANGE;

    // ── State ──────────────────────────────────────────────────────────
    private MontoyaApi api;
    private Logging log;
    private ServerSocket serverSocket;
    private ExecutorService httpThreadPool;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile boolean scopeGuardEnabled = true;

    // Fallback correlation map: messageId -> CaseInfo
    private final ConcurrentHashMap<Integer, CaseInfo> caseMap = new ConcurrentHashMap<>();
    private final AtomicInteger taggedCount = new AtomicInteger(0);
    private final List<String> activityLog = Collections.synchronizedList(new ArrayList<>());

    // Scanner audit tracking (no audit ID in API, so we track by index)
    private final ConcurrentHashMap<Integer, Audit> activeAudits = new ConcurrentHashMap<>();
    private final AtomicInteger auditIdCounter = new AtomicInteger(0);

    // ── Inner types ────────────────────────────────────────────────────
    private record CaseInfo(String caseId, Set<Integer> expectedStatuses) {}

    // ── Extension lifecycle ────────────────────────────────────────────
    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.log = api.logging();

        api.extension().setName("BurpBridge v" + VERSION);

        api.proxy().registerRequestHandler(new BridgeRequestHandler());
        api.proxy().registerResponseHandler(new BridgeResponseHandler());

        api.extension().registerUnloadingHandler(this::shutdown);

        startHttpServer();
        registerStatusTab();

        log.logToOutput("BurpBridge v" + VERSION + " loaded — listening on " + LISTEN_HOST + ":" + LISTEN_PORT);
        logActivity("Extension loaded");
    }

    private void startHttpServer() {
        httpThreadPool = Executors.newFixedThreadPool(10);
        try {
            serverSocket = new ServerSocket();
            serverSocket.setReuseAddress(true);
            serverSocket.bind(new InetSocketAddress(LISTEN_HOST, LISTEN_PORT));
            running.set(true);

            Thread acceptThread = new Thread(() -> {
                while (running.get()) {
                    try {
                        Socket client = serverSocket.accept();
                        client.setSoTimeout(30000);
                        httpThreadPool.submit(() -> handleClient(client));
                    } catch (IOException e) {
                        if (running.get()) {
                            log.logToError("Accept error: " + e.getMessage());
                        }
                    }
                }
            }, "BurpBridge-Accept");
            acceptThread.setDaemon(true);
            acceptThread.start();
        } catch (IOException e) {
            log.logToError("Failed to start HTTP server on " + LISTEN_HOST + ":" + LISTEN_PORT + " — " + e.getMessage());
        }
    }

    private void shutdown() {
        running.set(false);
        logActivity("Extension unloading");

        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException e) {
            log.logToError("Error closing server socket: " + e.getMessage());
        }

        if (httpThreadPool != null) {
            httpThreadPool.shutdownNow();
        }

        caseMap.clear();
        activeAudits.clear();

        log.logToOutput("BurpBridge v" + VERSION + " unloaded — port " + LISTEN_PORT + " released");
    }

    // ── Proxy handlers ─────────────────────────────────────────────────

    private class BridgeRequestHandler implements ProxyRequestHandler {
        @Override
        public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest interceptedRequest) {
            String caseId = interceptedRequest.headerValue(HEADER_CASE);
            if (caseId == null) {
                return ProxyRequestReceivedAction.continueWith(interceptedRequest);
            }

            String expectHeader = interceptedRequest.headerValue(HEADER_EXPECT);
            Set<Integer> expectedStatuses = parseExpectedStatuses(expectHeader);

            HttpRequest stripped = interceptedRequest
                    .withRemovedHeader(HEADER_CASE)
                    .withRemovedHeader(HEADER_EXPECT);

            // Store in annotations
            String notesPayload = "BB:" + caseId + "|" + statusSetToString(expectedStatuses);
            Annotations annotations = Annotations.annotations(notesPayload);

            // Also store in fallback map keyed by messageId
            caseMap.put(interceptedRequest.messageId(), new CaseInfo(caseId, expectedStatuses));

            taggedCount.incrementAndGet();
            logActivity("Tagged: " + caseId + " → " + interceptedRequest.method() + " " + interceptedRequest.path());

            return ProxyRequestReceivedAction.continueWith(stripped, annotations);
        }

        @Override
        public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest interceptedRequest) {
            return ProxyRequestToBeSentAction.continueWith(interceptedRequest);
        }
    }

    private class BridgeResponseHandler implements ProxyResponseHandler {
        @Override
        public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse interceptedResponse) {
            // Try annotations first
            CaseInfo info = null;
            Annotations existing = interceptedResponse.annotations();
            String notes = existing.notes();

            if (notes != null && notes.startsWith("BB:")) {
                info = parseCaseInfoFromNotes(notes);
            }

            // Fallback: correlation map
            if (info == null) {
                info = caseMap.remove(interceptedResponse.messageId());
            }

            if (info == null) {
                return ProxyResponseReceivedAction.continueWith(interceptedResponse);
            }

            int status = interceptedResponse.statusCode();
            HighlightColor color = determineColor(status, info.expectedStatuses);
            int bodyLen = interceptedResponse.body() != null ? interceptedResponse.body().length() : 0;

            String displayNotes = info.caseId + " | " + status + " | " + bodyLen + "B";
            Annotations updated = Annotations.annotations(displayNotes, color);

            return ProxyResponseReceivedAction.continueWith(interceptedResponse, updated);
        }

        @Override
        public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse interceptedResponse) {
            return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
        }
    }

    private HighlightColor determineColor(int status, Set<Integer> expected) {
        if (expected.contains(status)) return COLOR_EXPECTED;
        if (status == 401 || status == 403) return COLOR_AUTH_FAIL;
        if (status >= 500 && status < 600) return COLOR_SERVER_ERROR;
        return COLOR_UNEXPECTED;
    }

    private Set<Integer> parseExpectedStatuses(String header) {
        Set<Integer> result = new HashSet<>();
        if (header == null || header.isBlank()) {
            result.add(200);
            return result;
        }
        for (String s : header.split(",")) {
            try {
                result.add(Integer.parseInt(s.trim()));
            } catch (NumberFormatException ignored) {}
        }
        if (result.isEmpty()) result.add(200);
        return result;
    }

    private String statusSetToString(Set<Integer> statuses) {
        return statuses.stream().sorted().map(String::valueOf).collect(Collectors.joining(","));
    }

    private CaseInfo parseCaseInfoFromNotes(String notes) {
        // Format: BB:caseId|status1,status2
        String payload = notes.substring(3);
        String[] parts = payload.split("\\|", 2);
        if (parts.length < 2) return null;
        String caseId = parts[0];
        Set<Integer> statuses = new HashSet<>();
        for (String s : parts[1].split(",")) {
            try { statuses.add(Integer.parseInt(s.trim())); } catch (NumberFormatException ignored) {}
        }
        if (statuses.isEmpty()) statuses.add(200);
        return new CaseInfo(caseId, statuses);
    }

    // ── HTTP server request handling ───────────────────────────────────

    private void handleClient(Socket client) {
        try (client;
             BufferedReader reader = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
             OutputStream out = client.getOutputStream()) {

            String requestLine = reader.readLine();
            if (requestLine == null) return;

            String[] parts = requestLine.split(" ", 3);
            if (parts.length < 2) { sendError(out, 400, "Bad request"); return; }

            String method = parts[0];
            String fullPath = parts[1];

            // Read headers
            Map<String, String> headers = new LinkedHashMap<>();
            String line;
            int contentLength = 0;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                int sep = line.indexOf(':');
                if (sep > 0) {
                    String name = line.substring(0, sep).trim().toLowerCase();
                    String value = line.substring(sep + 1).trim();
                    headers.put(name, value);
                    if (name.equals("content-length")) {
                        try { contentLength = Integer.parseInt(value); } catch (NumberFormatException ignored) {}
                    }
                }
            }

            // Read body
            String body = "";
            if (contentLength > 0) {
                char[] buf = new char[contentLength];
                int read = 0;
                while (read < contentLength) {
                    int r = reader.read(buf, read, contentLength - read);
                    if (r == -1) break;
                    read += r;
                }
                body = new String(buf, 0, read);
            }

            // Parse path and query
            String path = fullPath;
            String query = "";
            int qIdx = fullPath.indexOf('?');
            if (qIdx >= 0) {
                path = fullPath.substring(0, qIdx);
                query = fullPath.substring(qIdx + 1);
            }
            Map<String, String> params = parseQueryString(query);

            route(method, path, params, body, out);

        } catch (Exception e) {
            log.logToError("Client handler error: " + e.getMessage());
        }
    }

    private void route(String method, String path, Map<String, String> params, String body, OutputStream out) throws IOException {
        try {
            switch (method + " " + path) {
                case "GET /status" -> handleStatus(out);
                case "GET /history" -> handleHistory(params, out);
                case "GET /history/search" -> handleHistorySearch(params, out);
                case "GET /history/stats" -> handleHistoryStats(out);
                case "GET /domains" -> handleDomains(params, out);
                case "GET /sitemap" -> handleSitemap(params, out);
                case "POST /sitemap/add" -> handleSitemapAdd(body, out);
                case "POST /annotate" -> handleAnnotate(body, out);
                case "POST /repeater" -> handleRepeater(body, out);
                case "POST /organizer" -> handleOrganizer(body, out);
                case "GET /collaborator/payload" -> handleCollabPayload(out);
                case "GET /collaborator/interactions" -> handleCollabInteractions(out);
                case "GET /issues" -> handleIssues(params, out);
                case "POST /scan" -> handleScan(body, out);
                case "POST /send" -> handleSend(body, out);
                default -> {
                    // Check parameterized routes
                    if (method.equals("GET") && path.startsWith("/history/") && !path.equals("/history/search") && !path.equals("/history/stats")) {
                        handleHistoryItem(path.substring("/history/".length()), params, out);
                    } else if (method.equals("GET") && path.startsWith("/scan/")) {
                        handleScanStatus(path.substring("/scan/".length()), out);
                    } else {
                        sendError(out, 404, "Not found: " + method + " " + path);
                    }
                }
            }
        } catch (Exception e) {
            log.logToError("Route error on " + method + " " + path + ": " + e.getMessage());
            sendError(out, 500, "Internal error: " + e.getMessage());
        }
    }

    // ── Endpoint handlers ──────────────────────────────────────────────

    private void handleStatus(OutputStream out) throws IOException {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("status", running.get() ? "RUNNING" : "DOWN");
        resp.put("version", VERSION);
        resp.put("listenPort", LISTEN_PORT);
        resp.put("historyCount", history.size());
        resp.put("siteMapCount", api.siteMap().requestResponses().size());
        resp.put("scopeGuardEnabled", scopeGuardEnabled);
        resp.put("taggedRequests", taggedCount.get());
        resp.put("pendingCorrelations", caseMap.size());
        sendJson(out, 200, resp);
    }

    private void handleHistory(Map<String, String> params, OutputStream out) throws IOException {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        int offset = intParam(params, "offset", 0);
        int limit = intParam(params, "limit", 100);
        boolean nobody = params.containsKey("nobody");

        List<Map<String, Object>> items = new ArrayList<>();
        int end = Math.min(offset + limit, history.size());
        for (int i = offset; i < end; i++) {
            items.add(proxyItemToMap(history.get(i), i, nobody));
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("total", history.size());
        resp.put("offset", offset);
        resp.put("limit", limit);
        resp.put("count", items.size());
        resp.put("items", items);
        sendJson(out, 200, resp);
    }

    private void handleHistorySearch(Map<String, String> params, OutputStream out) throws IOException {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        int offset = intParam(params, "offset", 0);
        int limit = intParam(params, "limit", 100);
        boolean nobody = params.containsKey("nobody");

        String urlFilter = params.get("url");
        String domainFilter = params.get("domain");
        String methodFilter = params.get("method");
        String statusFilter = params.get("status");
        String extFilter = params.get("ext");
        String searchFilter = params.get("search");
        String bodygrepFilter = params.get("bodygrep");
        String excludeFilter = params.get("exclude");
        String minsizeStr = params.get("minsize");
        String maxsizeStr = params.get("maxsize");
        String caseFilter = params.get("case");
        String colorFilter = params.get("color");

        Integer minsize = minsizeStr != null ? Integer.parseInt(minsizeStr) : null;
        Integer maxsize = maxsizeStr != null ? Integer.parseInt(maxsizeStr) : null;
        Set<Integer> statusSet = statusFilter != null ? parseIntSet(statusFilter) : null;

        List<Map<String, Object>> items = new ArrayList<>();
        int matched = 0;

        for (int i = 0; i < history.size(); i++) {
            ProxyHttpRequestResponse item = history.get(i);
            HttpRequest req = item.finalRequest();
            String reqUrl = req.url();

            // URL filter
            if (urlFilter != null && !reqUrl.toLowerCase().contains(urlFilter.toLowerCase())) continue;

            // Domain filter
            if (domainFilter != null) {
                String host = req.httpService().host();
                if (!host.toLowerCase().contains(domainFilter.toLowerCase())) continue;
            }

            // Method filter
            if (methodFilter != null && !req.method().equalsIgnoreCase(methodFilter)) continue;

            // Status filter
            if (statusSet != null && item.hasResponse()) {
                if (!statusSet.contains((int) item.response().statusCode())) continue;
            }

            // Extension filter
            if (extFilter != null) {
                String path = req.path();
                int dotIdx = path.lastIndexOf('.');
                int slashIdx = path.lastIndexOf('/');
                int qIdx = path.indexOf('?');
                String fileExt = "";
                if (dotIdx > slashIdx && (qIdx == -1 || dotIdx < qIdx)) {
                    fileExt = qIdx > dotIdx ? path.substring(dotIdx + 1, qIdx) : path.substring(dotIdx + 1);
                }
                if (!fileExt.equalsIgnoreCase(extFilter)) continue;
            }

            // Search in URL
            if (searchFilter != null && !reqUrl.toLowerCase().contains(searchFilter.toLowerCase())) continue;

            // Body grep
            if (bodygrepFilter != null && item.hasResponse()) {
                String respBody = item.response().bodyToString();
                if (!respBody.toLowerCase().contains(bodygrepFilter.toLowerCase())) continue;
            }

            // Exclude
            if (excludeFilter != null && reqUrl.toLowerCase().contains(excludeFilter.toLowerCase())) continue;

            // Size filters
            if (item.hasResponse()) {
                int respLen = item.response().toByteArray().length();
                if (minsize != null && respLen < minsize) continue;
                if (maxsize != null && respLen > maxsize) continue;
            }

            // Case filter (by annotation notes)
            if (caseFilter != null) {
                String notes = item.annotations().notes();
                if (notes == null || !notes.startsWith(caseFilter)) continue;
            }

            // Color filter
            if (colorFilter != null) {
                HighlightColor itemColor = item.annotations().highlightColor();
                if (itemColor == null || !itemColor.name().equalsIgnoreCase(colorFilter)) continue;
            }

            matched++;
            if (matched > offset && items.size() < limit) {
                items.add(proxyItemToMap(item, i, nobody));
            }
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("total", matched);
        resp.put("offset", offset);
        resp.put("limit", limit);
        resp.put("count", items.size());
        resp.put("items", items);
        sendJson(out, 200, resp);
    }

    private void handleHistoryItem(String indexStr, Map<String, String> params, OutputStream out) throws IOException {
        int index;
        try { index = Integer.parseInt(indexStr); } catch (NumberFormatException e) {
            sendError(out, 400, "Invalid index: " + indexStr); return;
        }
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        if (index < 0 || index >= history.size()) {
            sendError(out, 404, "Index " + index + " out of range (0-" + (history.size() - 1) + ")"); return;
        }
        sendJson(out, 200, proxyItemToMap(history.get(index), index, false));
    }

    private void handleHistoryStats(OutputStream out) throws IOException {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        Map<String, Integer> domains = new LinkedHashMap<>();
        Map<String, Integer> methods = new LinkedHashMap<>();
        Map<Integer, Integer> statuses = new LinkedHashMap<>();
        long totalRequestBytes = 0;
        long totalResponseBytes = 0;

        for (ProxyHttpRequestResponse item : history) {
            HttpRequest req = item.finalRequest();
            String host = req.httpService().host();
            domains.merge(host, 1, Integer::sum);
            methods.merge(req.method(), 1, Integer::sum);
            totalRequestBytes += req.toByteArray().length();
            if (item.hasResponse()) {
                statuses.merge((int) item.response().statusCode(), 1, Integer::sum);
                totalResponseBytes += item.response().toByteArray().length();
            }
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("totalItems", history.size());
        resp.put("domains", domains);
        resp.put("methods", methods);
        resp.put("statuses", statuses);
        resp.put("totalRequestBytes", totalRequestBytes);
        resp.put("totalResponseBytes", totalResponseBytes);
        sendJson(out, 200, resp);
    }

    private void handleDomains(Map<String, String> params, OutputStream out) throws IOException {
        List<ProxyHttpRequestResponse> history = api.proxy().history();
        Map<String, Integer> domains = new LinkedHashMap<>();
        for (ProxyHttpRequestResponse item : history) {
            String host = item.finalRequest().httpService().host();
            domains.merge(host, 1, Integer::sum);
        }

        String sort = params.getOrDefault("sort", "count");
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(domains.entrySet());
        if (sort.equals("alpha")) {
            sorted.sort(Map.Entry.comparingByKey());
        } else {
            sorted.sort(Map.Entry.<String, Integer>comparingByValue().reversed());
        }

        List<Map<String, Object>> domainList = new ArrayList<>();
        for (Map.Entry<String, Integer> e : sorted) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("domain", e.getKey());
            d.put("count", e.getValue());
            domainList.add(d);
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("count", domainList.size());
        resp.put("domains", domainList);
        sendJson(out, 200, resp);
    }

    private void handleSitemap(Map<String, String> params, OutputStream out) throws IOException {
        List<HttpRequestResponse> sitemap = api.siteMap().requestResponses();
        int limit = intParam(params, "limit", 100);
        boolean nobody = params.containsKey("nobody");

        List<Map<String, Object>> items = new ArrayList<>();
        int end = Math.min(limit, sitemap.size());
        for (int i = 0; i < end; i++) {
            items.add(requestResponseToMap(sitemap.get(i), i, nobody));
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("total", sitemap.size());
        resp.put("count", items.size());
        resp.put("items", items);
        sendJson(out, 200, resp);
    }

    private void handleSitemapAdd(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        String requestB64 = (String) json.get("request");
        String responseB64 = (String) json.get("response");
        String url = (String) json.get("url");
        String notes = (String) json.get("notes");
        String color = (String) json.get("color");

        if (requestB64 == null) { sendError(out, 400, "Missing 'request' (base64)"); return; }

        byte[] reqBytes = Base64.getDecoder().decode(requestB64);
        HttpRequest request;
        if (url != null) {
            request = HttpRequest.httpRequest(HttpService.httpService(url), new String(reqBytes, StandardCharsets.UTF_8));
        } else {
            request = HttpRequest.httpRequest(new String(reqBytes, StandardCharsets.UTF_8));
        }

        if (scopeGuardEnabled && !api.scope().isInScope(request.url())) {
            sendError(out, 403, "Scope guard: " + request.url() + " is out of scope"); return;
        }

        HttpRequestResponse reqResp;
        if (responseB64 != null) {
            byte[] respBytes = Base64.getDecoder().decode(responseB64);
            HttpResponse response = HttpResponse.httpResponse(new String(respBytes, StandardCharsets.UTF_8));
            reqResp = HttpRequestResponse.httpRequestResponse(request, response);
        } else {
            reqResp = HttpRequestResponse.httpRequestResponse(request, null);
        }

        if (notes != null || color != null) {
            Annotations ann = Annotations.annotations();
            if (notes != null) ann = ann.withNotes(notes);
            if (color != null) {
                try {
                    ann = ann.withHighlightColor(HighlightColor.valueOf(color.toUpperCase()));
                } catch (IllegalArgumentException ignored) {}
            }
            reqResp = reqResp.withAnnotations(ann);
        }

        api.siteMap().add(reqResp);

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("message", "Added to site map");
        sendJson(out, 200, resp);
    }

    private void handleAnnotate(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        Number indexNum = (Number) json.get("index");
        String color = (String) json.get("color");
        String note = (String) json.get("note");

        if (indexNum == null) { sendError(out, 400, "Missing 'index'"); return; }
        int index = indexNum.intValue();

        List<ProxyHttpRequestResponse> history = api.proxy().history();
        if (index < 0 || index >= history.size()) {
            sendError(out, 404, "Index " + index + " out of range"); return;
        }

        ProxyHttpRequestResponse item = history.get(index);
        Annotations annotations = item.annotations();

        if (color != null) {
            try {
                annotations.setHighlightColor(HighlightColor.valueOf(color.toUpperCase()));
            } catch (IllegalArgumentException e) {
                sendError(out, 400, "Invalid color: " + color + ". Valid: " + Arrays.toString(HighlightColor.values())); return;
            }
        }
        if (note != null) {
            annotations.setNotes(note);
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("index", index);
        resp.put("color", annotations.highlightColor().name());
        resp.put("notes", annotations.notes());
        sendJson(out, 200, resp);
    }

    private void handleRepeater(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        String tabName = (String) json.get("tabName");
        String requestB64 = (String) json.get("request");
        String url = (String) json.get("url");
        Number indexNum = (Number) json.get("index");

        HttpRequest request;
        boolean fromHistory = false;
        if (requestB64 != null) {
            byte[] reqBytes = Base64.getDecoder().decode(requestB64);
            if (url != null) {
                HttpService service = HttpService.httpService(url);
                request = HttpRequest.httpRequest(service, new String(reqBytes, StandardCharsets.UTF_8));
            } else {
                request = HttpRequest.httpRequest(new String(reqBytes, StandardCharsets.UTF_8));
            }
        } else if (indexNum != null) {
            int index = indexNum.intValue();
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (index < 0 || index >= history.size()) {
                sendError(out, 404, "Index " + index + " out of range"); return;
            }
            request = history.get(index).finalRequest();
            fromHistory = true;
        } else {
            sendError(out, 400, "Provide 'request' (base64) or 'index'"); return;
        }

        // Scope guard only on new requests, not items already in history
        if (!fromHistory && scopeGuardEnabled && !api.scope().isInScope(request.url())) {
            sendError(out, 403, "Scope guard: " + request.url() + " is out of scope"); return;
        }

        if (tabName != null) {
            api.repeater().sendToRepeater(request, tabName);
        } else {
            api.repeater().sendToRepeater(request);
        }

        logActivity("Repeater: " + (tabName != null ? tabName : "(default)") + " → " + request.method() + " " + request.url());

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("tabName", tabName);
        resp.put("method", request.method());
        resp.put("url", request.url());
        sendJson(out, 200, resp);
    }

    private void handleOrganizer(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        Number indexNum = (Number) json.get("index");
        String requestB64 = (String) json.get("request");
        String responseB64 = (String) json.get("response");

        if (indexNum != null) {
            int index = indexNum.intValue();
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (index < 0 || index >= history.size()) {
                sendError(out, 404, "Index " + index + " out of range"); return;
            }
            ProxyHttpRequestResponse item = history.get(index);
            if (item.hasResponse()) {
                api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(item.finalRequest(), item.response()));
            } else {
                api.organizer().sendToOrganizer(item.finalRequest());
            }
        } else if (requestB64 != null) {
            byte[] reqBytes = Base64.getDecoder().decode(requestB64);
            HttpRequest request = HttpRequest.httpRequest(new String(reqBytes, StandardCharsets.UTF_8));
            if (responseB64 != null) {
                byte[] respBytes = Base64.getDecoder().decode(responseB64);
                HttpResponse response = HttpResponse.httpResponse(new String(respBytes, StandardCharsets.UTF_8));
                api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(request, response));
            } else {
                api.organizer().sendToOrganizer(request);
            }
        } else {
            sendError(out, 400, "Provide 'index' or 'request' (base64)"); return;
        }

        logActivity("Organizer: item queued for review");

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("message", "Sent to Organizer");
        sendJson(out, 200, resp);
    }

    private void handleCollabPayload(OutputStream out) throws IOException {
        try {
            CollaboratorClient client = api.collaborator().createClient();
            CollaboratorPayload payload = client.generatePayload();
            String domain = payload.toString();

            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("payload", domain);
            resp.put("server", client.server().address());
            sendJson(out, 200, resp);
        } catch (Exception e) {
            sendError(out, 500, "Collaborator error: " + e.getMessage());
        }
    }

    private void handleCollabInteractions(OutputStream out) throws IOException {
        try {
            CollaboratorClient client = api.collaborator().createClient();
            List<Interaction> interactions = client.getAllInteractions();
            List<Map<String, Object>> items = new ArrayList<>();
            for (Interaction interaction : interactions) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", interaction.id().toString());
                item.put("type", interaction.type().name());
                item.put("clientIp", interaction.clientIp().toString());
                item.put("timestamp", interaction.timeStamp().toString());
                items.add(item);
            }

            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("count", items.size());
            resp.put("interactions", items);
            sendJson(out, 200, resp);
        } catch (Exception e) {
            sendError(out, 500, "Collaborator error: " + e.getMessage());
        }
    }

    private void handleIssues(Map<String, String> params, OutputStream out) throws IOException {
        List<AuditIssue> issues = api.siteMap().issues();
        String severityFilter = params.get("severity");
        Set<String> severities = severityFilter != null
                ? Arrays.stream(severityFilter.split(",")).map(String::trim).map(String::toUpperCase).collect(Collectors.toSet())
                : null;

        // Dedup by (name, URL)
        Map<String, Map<String, Object>> deduped = new LinkedHashMap<>();
        for (AuditIssue issue : issues) {
            if (severities != null && !severities.contains(issue.severity().name().toUpperCase())) continue;
            String key = issue.name() + "|" + issue.baseUrl();
            if (!deduped.containsKey(key)) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("name", issue.name());
                item.put("url", issue.baseUrl());
                item.put("severity", issue.severity().name());
                item.put("confidence", issue.confidence().name());
                item.put("detail", issue.detail());
                deduped.put(key, item);
            }
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("count", deduped.size());
        resp.put("issues", new ArrayList<>(deduped.values()));
        sendJson(out, 200, resp);
    }

    private void handleScan(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        @SuppressWarnings("unchecked")
        List<String> urls = (List<String>) json.get("urls");
        if (urls == null || urls.isEmpty()) { sendError(out, 400, "Missing 'urls' array"); return; }

        // Scope check all URLs
        if (scopeGuardEnabled) {
            for (String url : urls) {
                if (!api.scope().isInScope(url)) {
                    sendError(out, 403, "Scope guard: " + url + " is out of scope"); return;
                }
            }
        }

        Audit audit = api.scanner().startAudit(
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS)
        );

        for (String url : urls) {
            HttpRequest request = HttpRequest.httpRequest(url);
            audit.addRequest(request);
        }

        int auditId = auditIdCounter.incrementAndGet();
        activeAudits.put(auditId, audit);

        logActivity("Scan started: ID " + auditId + " with " + urls.size() + " URLs");

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("scanId", auditId);
        resp.put("urlCount", urls.size());
        resp.put("status", audit.statusMessage());
        sendJson(out, 200, resp);
    }

    private void handleScanStatus(String idStr, OutputStream out) throws IOException {
        int scanId;
        try { scanId = Integer.parseInt(idStr); } catch (NumberFormatException e) {
            sendError(out, 400, "Invalid scan ID: " + idStr); return;
        }
        Audit audit = activeAudits.get(scanId);
        if (audit == null) {
            sendError(out, 404, "No scan with ID " + scanId); return;
        }

        List<AuditIssue> issues = audit.issues();
        List<Map<String, Object>> issueList = new ArrayList<>();
        for (AuditIssue issue : issues) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", issue.name());
            item.put("url", issue.baseUrl());
            item.put("severity", issue.severity().name());
            item.put("confidence", issue.confidence().name());
            issueList.add(item);
        }

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("scanId", scanId);
        resp.put("status", audit.statusMessage());
        resp.put("requestCount", audit.requestCount());
        resp.put("errorCount", audit.errorCount());
        resp.put("insertionPoints", audit.insertionPointCount());
        resp.put("issueCount", issues.size());
        resp.put("issues", issueList);
        sendJson(out, 200, resp);
    }

    private void handleSend(String body, OutputStream out) throws IOException {
        Map<String, Object> json = parseJson(body);
        String requestB64 = (String) json.get("request");
        String url = (String) json.get("url");
        if (requestB64 == null) { sendError(out, 400, "Missing 'request' (base64)"); return; }

        byte[] reqBytes = Base64.getDecoder().decode(requestB64);
        HttpRequest request;
        if (url != null) {
            request = HttpRequest.httpRequest(HttpService.httpService(url), new String(reqBytes, StandardCharsets.UTF_8));
        } else {
            request = HttpRequest.httpRequest(new String(reqBytes, StandardCharsets.UTF_8));
        }

        if (scopeGuardEnabled && !api.scope().isInScope(request.url())) {
            sendError(out, 403, "Scope guard: " + request.url() + " is out of scope"); return;
        }

        HttpRequestResponse result = api.http().sendRequest(request);

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("warning", "This request was sent via api.http().sendRequest() and does NOT appear in Proxy History.");
        resp.put("status", result.response().statusCode());
        resp.put("responseLength", result.response().toByteArray().length());
        resp.put("request", Base64.getEncoder().encodeToString(result.request().toByteArray().getBytes()));
        resp.put("response", Base64.getEncoder().encodeToString(result.response().toByteArray().getBytes()));
        sendJson(out, 200, resp);
    }

    // ── Status tab ─────────────────────────────────────────────────────

    private void registerStatusTab() {
        SwingUtilities.invokeLater(() -> {
            JPanel panel = new JPanel(new BorderLayout(10, 10));
            panel.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15));

            // Info panel at the top
            JPanel infoPanel = new JPanel(new GridLayout(0, 2, 10, 5));
            infoPanel.setBorder(BorderFactory.createTitledBorder("BurpBridge Status"));

            JLabel statusLabel = new JLabel(running.get() ? "RUNNING" : "DOWN");
            statusLabel.setForeground(running.get() ? new Color(0, 150, 0) : Color.RED);
            infoPanel.add(new JLabel("Listener:")); infoPanel.add(statusLabel);
            infoPanel.add(new JLabel("Port:")); infoPanel.add(new JLabel(String.valueOf(LISTEN_PORT)));
            infoPanel.add(new JLabel("Version:")); infoPanel.add(new JLabel(VERSION));

            JLabel scopeLabel = new JLabel(scopeGuardEnabled ? "ENABLED" : "DISABLED");
            scopeLabel.setForeground(scopeGuardEnabled ? new Color(0, 150, 0) : Color.ORANGE);
            infoPanel.add(new JLabel("Scope Guard:")); infoPanel.add(scopeLabel);

            JLabel taggedLabel = new JLabel(String.valueOf(taggedCount.get()));
            infoPanel.add(new JLabel("Tagged Requests:")); infoPanel.add(taggedLabel);

            // Color map display
            JPanel colorPanel = new JPanel(new GridLayout(0, 2, 10, 5));
            colorPanel.setBorder(BorderFactory.createTitledBorder("Color Map"));
            colorPanel.add(new JLabel("Expected status:")); colorPanel.add(new JLabel(COLOR_EXPECTED.name()));
            colorPanel.add(new JLabel("401/403:")); colorPanel.add(new JLabel(COLOR_AUTH_FAIL.name()));
            colorPanel.add(new JLabel("5xx:")); colorPanel.add(new JLabel(COLOR_SERVER_ERROR.name()));
            colorPanel.add(new JLabel("Other:")); colorPanel.add(new JLabel(COLOR_UNEXPECTED.name()));

            JPanel topPanel = new JPanel(new GridLayout(1, 2, 10, 0));
            topPanel.add(infoPanel);
            topPanel.add(colorPanel);

            // Activity log
            JTextArea logArea = new JTextArea();
            logArea.setEditable(false);
            logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            JScrollPane logScroll = new JScrollPane(logArea);
            logScroll.setBorder(BorderFactory.createTitledBorder("Recent Activity"));

            // Refresh timer
            javax.swing.Timer timer = new javax.swing.Timer(2000, e -> {
                statusLabel.setText(running.get() ? "RUNNING" : "DOWN");
                statusLabel.setForeground(running.get() ? new Color(0, 150, 0) : Color.RED);
                scopeLabel.setText(scopeGuardEnabled ? "ENABLED" : "DISABLED");
                scopeLabel.setForeground(scopeGuardEnabled ? new Color(0, 150, 0) : Color.ORANGE);
                taggedLabel.setText(String.valueOf(taggedCount.get()));

                synchronized (activityLog) {
                    int start = Math.max(0, activityLog.size() - 100);
                    StringBuilder sb = new StringBuilder();
                    for (int i = start; i < activityLog.size(); i++) {
                        sb.append(activityLog.get(i)).append("\n");
                    }
                    logArea.setText(sb.toString());
                    logArea.setCaretPosition(logArea.getDocument().getLength());
                }
            });
            timer.start();

            panel.add(topPanel, BorderLayout.NORTH);
            panel.add(logScroll, BorderLayout.CENTER);

            api.userInterface().registerSuiteTab("BurpBridge", panel);
        });
    }

    // ── Utility methods ────────────────────────────────────────────────

    private Map<String, Object> proxyItemToMap(ProxyHttpRequestResponse item, int index, boolean nobody) {
        Map<String, Object> map = new LinkedHashMap<>();
        HttpRequest req = item.finalRequest();
        map.put("index", index);
        map.put("method", req.method());
        map.put("url", req.url());
        map.put("host", req.httpService().host());
        map.put("port", req.httpService().port());
        map.put("secure", req.httpService().secure());

        Annotations ann = item.annotations();
        map.put("notes", ann.notes());
        map.put("color", ann.highlightColor() != null ? ann.highlightColor().name() : "NONE");

        if (item.hasResponse()) {
            map.put("status", item.response().statusCode());
            map.put("responseLength", item.response().toByteArray().length());
            map.put("mimeType", item.mimeType() != null ? item.mimeType().name() : null);
        }

        map.put("time", item.time() != null ? item.time().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME) : null);

        if (!nobody) {
            map.put("request", Base64.getEncoder().encodeToString(req.toByteArray().getBytes()));
            if (item.hasResponse()) {
                map.put("response", Base64.getEncoder().encodeToString(item.response().toByteArray().getBytes()));
            }
        }

        return map;
    }

    private Map<String, Object> requestResponseToMap(HttpRequestResponse item, int index, boolean nobody) {
        Map<String, Object> map = new LinkedHashMap<>();
        HttpRequest req = item.request();
        map.put("index", index);
        map.put("method", req.method());
        map.put("url", req.url());
        map.put("host", req.httpService().host());

        if (item.response() != null) {
            map.put("status", item.response().statusCode());
            map.put("responseLength", item.response().toByteArray().length());
        }

        if (!nobody) {
            map.put("request", Base64.getEncoder().encodeToString(req.toByteArray().getBytes()));
            if (item.response() != null) {
                map.put("response", Base64.getEncoder().encodeToString(item.response().toByteArray().getBytes()));
            }
        }

        return map;
    }

    private void logActivity(String message) {
        String ts = java.time.LocalDateTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        activityLog.add("[" + ts + "] " + message);
        if (activityLog.size() > 500) {
            synchronized (activityLog) {
                while (activityLog.size() > 400) activityLog.remove(0);
            }
        }
    }

    private void sendJson(OutputStream out, int status, Map<String, Object> data) throws IOException {
        String json = mapToJson(data);
        String statusText = status == 200 ? "OK" : status == 400 ? "Bad Request" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Internal Server Error";
        String response = "HTTP/1.1 " + status + " " + statusText + "\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: " + json.getBytes(StandardCharsets.UTF_8).length + "\r\n" +
                "Connection: close\r\n" +
                "\r\n" + json;
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private void sendError(OutputStream out, int status, String message) throws IOException {
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("error", true);
        resp.put("message", message);
        resp.put("status", status);
        sendJson(out, status, resp);
    }

    private Map<String, String> parseQueryString(String query) {
        Map<String, String> params = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) return params;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
            String value = kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "";
            params.put(key, value);
        }
        return params;
    }

    private int intParam(Map<String, String> params, String key, int defaultValue) {
        String val = params.get(key);
        if (val == null || val.isEmpty()) return defaultValue;
        try { return Integer.parseInt(val); } catch (NumberFormatException e) { return defaultValue; }
    }

    private Set<Integer> parseIntSet(String csv) {
        Set<Integer> set = new HashSet<>();
        for (String s : csv.split(",")) {
            try { set.add(Integer.parseInt(s.trim())); } catch (NumberFormatException ignored) {}
        }
        return set;
    }

    // ── Minimal JSON serializer (no dependencies) ──────────────────────

    @SuppressWarnings("unchecked")
    private String mapToJson(Object obj) {
        if (obj == null) return "null";
        if (obj instanceof Boolean || obj instanceof Number) return obj.toString();
        if (obj instanceof String s) return "\"" + escapeJsonString(s) + "\"";
        if (obj instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) sb.append(",");
                sb.append("\"").append(escapeJsonString(entry.getKey().toString())).append("\":");
                sb.append(mapToJson(entry.getValue()));
                first = false;
            }
            sb.append("}");
            return sb.toString();
        }
        if (obj instanceof List<?> list) {
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(mapToJson(list.get(i)));
            }
            sb.append("]");
            return sb.toString();
        }
        return "\"" + escapeJsonString(obj.toString()) + "\"";
    }

    private String escapeJsonString(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.toString();
    }

    // Minimal JSON parser for request bodies
    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJson(String json) {
        json = json.trim();
        if (!json.startsWith("{")) return new LinkedHashMap<>();
        return (Map<String, Object>) parseJsonValue(new int[]{0}, json);
    }

    private Object parseJsonValue(int[] pos, String json) {
        skipWhitespace(pos, json);
        if (pos[0] >= json.length()) return null;
        char c = json.charAt(pos[0]);
        return switch (c) {
            case '{' -> parseJsonObject(pos, json);
            case '[' -> parseJsonArray(pos, json);
            case '"' -> parseJsonStringValue(pos, json);
            case 't', 'f' -> parseJsonBoolean(pos, json);
            case 'n' -> { pos[0] += 4; yield null; }
            default -> parseJsonNumber(pos, json);
        };
    }

    private Map<String, Object> parseJsonObject(int[] pos, String json) {
        Map<String, Object> map = new LinkedHashMap<>();
        pos[0]++; // skip {
        skipWhitespace(pos, json);
        if (pos[0] < json.length() && json.charAt(pos[0]) == '}') { pos[0]++; return map; }
        while (pos[0] < json.length()) {
            skipWhitespace(pos, json);
            String key = parseJsonStringValue(pos, json);
            skipWhitespace(pos, json);
            pos[0]++; // skip :
            Object value = parseJsonValue(pos, json);
            map.put(key, value);
            skipWhitespace(pos, json);
            if (pos[0] < json.length() && json.charAt(pos[0]) == ',') pos[0]++;
            else break;
        }
        if (pos[0] < json.length() && json.charAt(pos[0]) == '}') pos[0]++;
        return map;
    }

    private List<Object> parseJsonArray(int[] pos, String json) {
        List<Object> list = new ArrayList<>();
        pos[0]++; // skip [
        skipWhitespace(pos, json);
        if (pos[0] < json.length() && json.charAt(pos[0]) == ']') { pos[0]++; return list; }
        while (pos[0] < json.length()) {
            list.add(parseJsonValue(pos, json));
            skipWhitespace(pos, json);
            if (pos[0] < json.length() && json.charAt(pos[0]) == ',') pos[0]++;
            else break;
        }
        if (pos[0] < json.length() && json.charAt(pos[0]) == ']') pos[0]++;
        return list;
    }

    private String parseJsonStringValue(int[] pos, String json) {
        pos[0]++; // skip opening "
        StringBuilder sb = new StringBuilder();
        while (pos[0] < json.length()) {
            char c = json.charAt(pos[0]);
            if (c == '"') { pos[0]++; break; }
            if (c == '\\') {
                pos[0]++;
                if (pos[0] < json.length()) {
                    char esc = json.charAt(pos[0]);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'u' -> {
                            String hex = json.substring(pos[0] + 1, pos[0] + 5);
                            sb.append((char) Integer.parseInt(hex, 16));
                            pos[0] += 4;
                        }
                    }
                }
            } else {
                sb.append(c);
            }
            pos[0]++;
        }
        return sb.toString();
    }

    private Object parseJsonNumber(int[] pos, String json) {
        int start = pos[0];
        boolean isFloat = false;
        while (pos[0] < json.length()) {
            char c = json.charAt(pos[0]);
            if (c == '.' || c == 'e' || c == 'E') isFloat = true;
            if (Character.isDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') pos[0]++;
            else break;
        }
        String numStr = json.substring(start, pos[0]);
        if (isFloat) return Double.parseDouble(numStr);
        long val = Long.parseLong(numStr);
        if (val >= Integer.MIN_VALUE && val <= Integer.MAX_VALUE) return (int) val;
        return val;
    }

    private Boolean parseJsonBoolean(int[] pos, String json) {
        if (json.startsWith("true", pos[0])) { pos[0] += 4; return true; }
        if (json.startsWith("false", pos[0])) { pos[0] += 5; return false; }
        return false;
    }

    private void skipWhitespace(int[] pos, String json) {
        while (pos[0] < json.length() && Character.isWhitespace(json.charAt(pos[0]))) pos[0]++;
    }
}
