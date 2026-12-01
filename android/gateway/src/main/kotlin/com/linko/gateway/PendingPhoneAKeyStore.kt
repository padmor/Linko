package com.linko.gateway

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Keeps an unpaired Phone A private key encrypted at rest until a verified
 * control-plane grant can turn it into a complete GatewaySessionCredentials.
 *
 * This store never exports the private key. The public key is safe to expose
 * to the pairing request. A grant verifier must be added before credentials
 * can be promoted into GatewayCredentialStore.
 */
class PendingPhoneAKeyStore(context: Context) {
    private val file: AtomicFile
    private val cipher = AesGcmCredentialCipher(AndroidKeystoreKeyProvider())

    init {
        val directory = File(context.applicationContext.noBackupFilesDir, DIRECTORY_NAME)
        if (!directory.exists() && !directory.mkdirs()) {
            throw GatewayCredentialException("Could not create private gateway key storage")
        }
        file = AtomicFile(File(directory, FILE_NAME))
    }

    @Synchronized
    fun saveKeyPair(pair: ByteArray) {
        require(pair.size == KEY_PAIR_SIZE) { "Phone A key pair has an invalid size" }
        require(!allZero(pair, 0, KEY_SIZE)) {
            "Phone A private key must not be empty"
        }
        require(!allZero(pair, KEY_SIZE, KEY_PAIR_SIZE)) {
            "Phone A public key must not be empty"
        }

        val encrypted = cipher.encrypt(pair)
        var output: FileOutputStream? = null
        try {
            output = file.startWrite()
            output.write(encrypted)
            file.finishWrite(output)
            output = null
        } catch (error: Exception) {
            output?.let { runCatching { file.failWrite(it) } }
            throw GatewayCredentialException("Could not securely save Phone A key pair", error)
        } finally {
            encrypted.fill(0)
        }
    }

    /** Returns only the public key, encoded as lowercase hexadecimal. */
    @Synchronized
    fun readPublicKeyHex(): String? {
        val encrypted = try {
            file.openRead().use { input ->
                val buffer = ByteArray(MAX_ENVELOPE_SIZE + 1)
                var total = 0
                try {
                    while (total < buffer.size) {
                        val count = input.read(buffer, total, buffer.size - total)
                        if (count < 0) break
                        if (count > 0) total += count
                    }
                    if (total > MAX_ENVELOPE_SIZE) {
                        throw GatewayCredentialException("Pending Phone A key record is too large")
                    }
                    buffer.copyOf(total)
                } finally {
                    buffer.fill(0)
                }
            }
        } catch (_: java.io.FileNotFoundException) {
            return null
        } catch (error: GatewayCredentialException) {
            throw error
        } catch (error: Exception) {
            throw GatewayCredentialException("Could not read pending Phone A key", error)
        }

        val plaintext = try {
            cipher.decrypt(encrypted)
        } finally {
            encrypted.fill(0)
        }

        try {
            if (plaintext.size != KEY_PAIR_SIZE) {
                throw GatewayCredentialException("Pending Phone A key record is invalid")
            }
            return plaintext.copyOfRange(KEY_SIZE, KEY_PAIR_SIZE).toHex()
        } finally {
            plaintext.fill(0)
        }
    }

    /**
     * Gives the pending key pair to a synchronous consumer and wipes every
     * decrypted/copy buffer immediately after the callback returns.
     * Returns false when Phone A has not prepared an identity yet.
     */
    @Synchronized
    fun withKeyPair(consumer: (privateKey: ByteArray, publicKey: ByteArray) -> Unit): Boolean {
        val encrypted = try {
            file.openRead().use { input ->
                val buffer = ByteArray(MAX_ENVELOPE_SIZE + 1)
                var total = 0
                try {
                    while (total < buffer.size) {
                        val count = input.read(buffer, total, buffer.size - total)
                        if (count < 0) break
                        if (count > 0) total += count
                    }
                    if (total > MAX_ENVELOPE_SIZE) {
                        throw GatewayCredentialException("Pending Phone A key record is too large")
                    }
                    buffer.copyOf(total)
                } finally {
                    buffer.fill(0)
                }
            }
        } catch (_: java.io.FileNotFoundException) {
            return false
        } catch (error: GatewayCredentialException) {
            throw error
        } catch (error: Exception) {
            throw GatewayCredentialException("Could not read pending Phone A key", error)
        }

        val plaintext = try {
            cipher.decrypt(encrypted)
        } finally {
            encrypted.fill(0)
        }

        val privateKey = try {
            if (plaintext.size != KEY_PAIR_SIZE ||
                allZero(plaintext, 0, KEY_SIZE) ||
                allZero(plaintext, KEY_SIZE, KEY_PAIR_SIZE)
            ) {
                throw GatewayCredentialException("Pending Phone A key record is invalid")
            }
            plaintext.copyOfRange(0, KEY_SIZE)
        } finally {
            // The public key is copied below before the complete record is wiped.
        }
        val publicKey = plaintext.copyOfRange(KEY_SIZE, KEY_PAIR_SIZE)
        plaintext.fill(0)

        try {
            consumer(privateKey, publicKey)
            return true
        } finally {
            privateKey.fill(0)
            publicKey.fill(0)
        }
    }

    @Synchronized
    fun delete() {
        file.delete()
    }    @Synchronized
    fun delete() {
        file.delete()
    }

    private fun allZero(value: ByteArray, start: Int, end: Int): Boolean {
        for (index in start until end) {
            if (value[index].toInt() != 0) return false
        }
        return true
    }

    private fun ByteArray.toHex(): String =
        joinToString(separator = "") { byte -> "%02x".format(byte) }

    private companion object {
        const val DIRECTORY_NAME = "linko"
        const val FILE_NAME = "phone-a-pending-key.bin"
        const val KEY_SIZE = 32
        const val KEY_PAIR_SIZE = KEY_SIZE * 2
        const val MAX_ENVELOPE_SIZE = KEY_PAIR_SIZE + 5 + 12 + 16
    }
}
