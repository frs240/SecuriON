package com.example.insecure

import android.util.Log
import java.security.MessageDigest
import java.util.Random
import javax.crypto.Cipher

class Legacy {
    fun weakHash(input: String): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(input.toByteArray())

    fun weakCipher() {
        Cipher.getInstance("DES/CBC/PKCS5Padding")
    }

    fun token(): Int = Random().nextInt()

    fun log(password: String) {
        Log.d("Legacy", "user password $password")
    }
}
