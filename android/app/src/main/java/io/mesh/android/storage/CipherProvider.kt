package io.mesh.android.storage

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface CipherProvider {
    fun encrypt(id: String, data: ByteArray): ByteArray
    fun decrypt(id: String, data: ByteArray): ByteArray
}

class GcmCipher(private val key: SecretKey) : CipherProvider {
    override fun encrypt(id: String, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(id.toByteArray())
        check(cipher.iv.size == 12)
        return cipher.iv + cipher.doFinal(data)
    }

    override fun decrypt(id: String, data: ByteArray): ByteArray {
        require(data.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(id.toByteArray())
        return cipher.doFinal(data, 12, data.size - 12)
    }
}
