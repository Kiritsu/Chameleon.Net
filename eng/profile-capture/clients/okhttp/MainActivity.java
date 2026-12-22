package net.chameleon.capture;

import android.app.Activity;
import android.content.Context;
import android.os.Bundle;
import android.util.Log;
import okhttp3.OkHttpClient;

/** Started by CaptureAndroid.ps1 with the inspector's addresses; says how it went in logcat. */
public final class MainActivity extends Activity {
    private static final String TAG = "ChameleonCapture";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String run = getIntent().getStringExtra("run");
        String https = getIntent().getStringExtra("https");
        String http = getIntent().getStringExtra("http");
        new Thread(() -> {
            try {
                initialize(getApplicationContext());
                OkHttpClientRequests.send(new OkHttpClient.Builder(), https, http);
                Log.i(TAG, "done " + run);
            } catch (Throwable t) {
                Log.e(TAG, "failed " + run, t);
            }
        }).start();
    }

    /** OkHttp 5 gets its Context from androidx.startup, which this app leaves out; OkHttp 4 needs none. */
    private static void initialize(Context context) throws Exception {
        try {
            Class<?> okHttp = Class.forName("okhttp3.OkHttp");
            okHttp.getMethod("initialize", Context.class).invoke(okHttp.getField("INSTANCE").get(null), context);
        } catch (NoSuchMethodException e) {
            Log.i(TAG, "OkHttp takes no Context.");
        }
    }
}
