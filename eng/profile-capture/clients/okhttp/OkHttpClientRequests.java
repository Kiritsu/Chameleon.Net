package net.chameleon.capture;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.Cookie;
import okhttp3.CookieJar;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.Okio;

/** OkHttp with its defaults, making the same requests as the other clients of CaptureTool.ps1. Compiles against OkHttp 4 and 5. */
final class OkHttpClientRequests {
    private static final String JSON = "{\"capture\":true}";

    private OkHttpClientRequests() {
    }

    static void send(OkHttpClient.Builder builder, String https, String http) throws Exception {
        OkHttpClient client = builder.cookieJar(new CaptureCookies()).build();
        for (String address : new String[] {https, http}) {
            get(client, address + "/capture/get", false);
            get(client, address + "/capture/headers", true);
            execute(client, callerHeaders(new Request.Builder().url(address + "/capture/post"))
                .post(RequestBody.create(JSON, MediaType.get("application/json")))
                .build());
        }

        get(client, https + "/capture/bytes/" + (32 << 20), false);
        webSocket(client, https + "/capture/ws");
        client.dispatcher().executorService().shutdown();
        client.connectionPool().evictAll();
    }

    private static Request.Builder callerHeaders(Request.Builder request) {
        return request.header("X-Capture-B", "b").header("X-Capture-A", "a");
    }

    private static void get(OkHttpClient client, String url, boolean callerHeaders) throws Exception {
        Request.Builder request = new Request.Builder().url(url);
        execute(client, (callerHeaders ? callerHeaders(request) : request).build());
    }

    private static void execute(OkHttpClient client, Request request) throws Exception {
        try (Response response = client.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new IllegalStateException(request.url() + ": " + response.code());
            }

            response.body().source().readAll(Okio.blackhole());
        }
    }

    private static void webSocket(OkHttpClient client, String url) throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        WebSocket socket = client.newWebSocket(callerHeaders(new Request.Builder().url(url)).build(), new WebSocketListener() {
            @Override
            public void onMessage(WebSocket webSocket, String text) {
                done.countDown();
            }

            @Override
            public void onFailure(WebSocket webSocket, Throwable t, Response response) {
                failure.compareAndSet(null, t);
                done.countDown();
            }
        });
        boolean answered = done.await(30, TimeUnit.SECONDS);
        socket.cancel();
        if (!answered || failure.get() != null) {
            throw new IllegalStateException("The WebSocket got no message.", failure.get());
        }
    }

    /** Two cookies for the POST, from a cookie jar: OkHttp then places the Cookie header itself. */
    private static final class CaptureCookies implements CookieJar {
        @Override
        public void saveFromResponse(HttpUrl url, List<Cookie> cookies) {
        }

        @Override
        public List<Cookie> loadForRequest(HttpUrl url) {
            return url.encodedPath().equals("/capture/post") ? Arrays.asList(cookie(url, "a", "1"), cookie(url, "b", "2")) : Collections.<Cookie>emptyList();
        }

        private static Cookie cookie(HttpUrl url, String name, String value) {
            return new Cookie.Builder().name(name).value(value).hostOnlyDomain(url.host()).build();
        }
    }
}
