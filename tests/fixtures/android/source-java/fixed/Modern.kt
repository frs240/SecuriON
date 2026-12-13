package com.example.secure

import android.util.Log
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher

class Modern {
    fun hash(input: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray())

    fun cipher() {
        Cipher.getInstance("AES/GCM/NoPadding")
    }

    fun token(): Int = SecureRandom().nextInt()

    fun log() {
        Log.d("Modern", "operation completed")
    }
}
