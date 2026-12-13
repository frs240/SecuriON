package com.example.secure;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;
import android.util.Log;
import android.webkit.WebView;

import java.io.File;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class Secure {
    private static final String TAG = "Secure";

    public void query(SQLiteDatabase db, String userId) {
        db.rawQuery("SELECT * FROM users WHERE id = ?", new String[]{userId});
    }

    public void store(SharedPreferences prefs, String value) {
        prefs.edit().putString("theme", value).apply();
    }

    public void hash(String input) throws Exception {
        MessageDigest.getInstance("SHA-256").digest(input.getBytes());
    }

    public void cipher() throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding");
    }

    public void token() {
        SecureRandom random = new SecureRandom();
    }

    public void logIt() {
        Log.d(TAG, "operation completed");
    }

    public void readFile(String safeName) throws Exception {
        File base = new File("/data/app/files");
        new File(base, safeName);
    }
}
