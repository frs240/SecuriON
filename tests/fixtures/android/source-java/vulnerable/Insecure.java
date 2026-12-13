package com.example.insecure;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;
import android.util.Log;
import android.webkit.WebView;

import java.io.File;
import java.security.MessageDigest;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class Insecure {
    private static final String TAG = "Insecure";

    public void exposeBridge(WebView view, Object bridge) {
        view.addJavascriptInterface(bridge, "App");
    }

    public void query(SQLiteDatabase db, String userId) {
        db.rawQuery("SELECT * FROM users WHERE id = " + userId, null);
    }

    public void store(SharedPreferences prefs, String value) {
        prefs.edit().putString("auth_token", value).apply();
    }

    public void hash(String input) throws Exception {
        MessageDigest.getInstance("MD5").digest(input.getBytes());
    }

    public void cipher() throws Exception {
        Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public void key(byte[] material) {
        new SecretKeySpec("hardcodedkey1234".getBytes(), "AES");
    }

    public void token() {
        Random random = new Random();
    }

    public void logIt(String token) {
        Log.d(TAG, "auth token is " + token);
    }

    public void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }

    public void readFile(String path) throws Exception {
        new File("/sdcard/data/" + path);
    }

    public void put(Intent intent, String value) {
        intent.putExtra("session_token", value);
    }
}
