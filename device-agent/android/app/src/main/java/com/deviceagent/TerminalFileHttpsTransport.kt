package com.deviceagent

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Proxy
import java.net.URI
import java.security.KeyFactory
import java.security.KeyStore
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread

internal class TerminalFileHttpsTransport private constructor(
    val nativeConfiguration: Array<String>,
    private val origin: String,
    private val context: SSLContext,
) {
    companion object {
        private const val BODY_LIMIT = 100L * 1024 * 1024
        private const val RESPONSE_LIMIT = 2048
        private const val PEM_LIMIT = 128 * 1024
        private const val NIL_UUID = "00000000-0000-0000-0000-000000000000"
        private val uuid = Regex("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")
        private val digest = Regex("[a-f0-9]{64}")
        private val grant = Regex("[A-Za-z0-9_-]{43}")

        private fun child(parent: File, name: String): File {
            val file = File(parent, name)
            require(file.canonicalFile == file)
            return file
        }

        private fun privateDirectory(parent: File, name: String): File {
            val dir = child(parent, name)
            if (!dir.isDirectory) require(dir.mkdir())
            Os.chmod(dir.path, 448)
            require(dir.isDirectory && dir.canonicalFile == dir)
            return dir
        }

        internal fun readProtected(file: File, limit: Int, key: Boolean = false): ByteArray {
            val descriptor = Os.open(file.path, OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW or
                OsConstants.O_NONBLOCK or OsConstants.O_RDONLY, 0)
            try {
                val metadata = Os.fstat(descriptor)
                require(OsConstants.S_ISREG(metadata.st_mode) && metadata.st_nlink == 1L &&
                    metadata.st_uid == Os.getuid() && metadata.st_size in 1L..limit.toLong() &&
                    (metadata.st_mode and (if (key) 63 else 18)) == 0)
                val bytes = ByteArray(metadata.st_size.toInt())
                var offset = 0
                while (offset < bytes.size) {
                    val count = Os.read(descriptor, bytes, offset, bytes.size - offset)
                    require(count > 0)
                    offset += count
                }
                require(Os.read(descriptor, ByteArray(1), 0, 1) == 0)
                return bytes
            } finally {
                Os.close(descriptor)
            }
        }

        private fun originIsValid(value: String): Boolean {
            val uri = URI(value)
            return uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null &&
                uri.rawPath.orEmpty().isEmpty() && uri.rawQuery == null && uri.rawFragment == null &&
                (uri.port == -1 || uri.port in 1..65535)
        }

        private fun certificates(bytes: ByteArray): List<X509Certificate> {
            val factory = CertificateFactory.getInstance("X.509")
            return factory.generateCertificates(ByteArrayInputStream(bytes)).map { it as X509Certificate }
                .also { require(it.isNotEmpty()) }
        }

        private fun tls(ca: File, cert: File, key: File): SSLContext {
            val client = certificates(readProtected(cert, PEM_LIMIT))
            val keyBytes = readProtected(key, PEM_LIMIT, key = true)
            val pem = String(keyBytes, Charsets.US_ASCII).trim()
            keyBytes.fill(0)
            val begin = "-----BEGIN PRIVATE KEY-----"
            val end = "-----END PRIVATE KEY-----"
            require(pem.startsWith(begin) && pem.endsWith(end))
            val decoded = Base64.decode(pem.removePrefix(begin).removeSuffix(end), Base64.DEFAULT)
            val privateKey = try {
                KeyFactory.getInstance(client.first().publicKey.algorithm)
                    .generatePrivate(PKCS8EncodedKeySpec(decoded))
            } finally {
                decoded.fill(0)
            }
            val leaf = client.first()
            leaf.checkValidity()
            val proofAlgorithm = when (leaf.publicKey.algorithm) {
                "RSA" -> "SHA256withRSA"
                "EC" -> "SHA256withECDSA"
                "Ed25519", "EdDSA" -> "Ed25519"
                else -> throw IllegalArgumentException("Unsupported key algorithm")
            }
            val material = "DeviceOps terminal file upload key check".toByteArray(Charsets.US_ASCII)
            val proof = Signature.getInstance(proofAlgorithm).apply {
                initSign(privateKey)
                update(material)
            }.sign()
            require(Signature.getInstance(proofAlgorithm).apply {
                initVerify(leaf.publicKey)
                update(material)
            }.verify(proof))
            val password = charArrayOf()
            val keys = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry("terminal-file-device", privateKey, password, client.toTypedArray())
            }
            val keyManager = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(keys, password)
            }
            val roots = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                certificates(readProtected(ca, PEM_LIMIT)).forEachIndexed { index, certificate ->
                    setCertificateEntry("terminal-file-root-$index", certificate)
                }
            }
            val trustManager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(roots)
            }
            return SSLContext.getInstance("TLS").apply { init(keyManager.keyManagers, trustManager.trustManagers, null) }
        }

        fun load(filesDir: File): TerminalFileHttpsTransport? = runCatching {
            val privateBase = filesDir.canonicalFile
            val provision = child(privateBase, "terminal-file-provision")
            require(provision.isDirectory)
            // Only this app-private provisioning file supplies destinations and
            // enables the transport. Intents, preferences and commands cannot override it.
            val fields = String(readProtected(child(provision, "transport.conf"), 2048), Charsets.US_ASCII)
                .lineSequence().filter(String::isNotBlank).map {
                    val (name, value) = it.split('=', limit = 2)
                    name to value
                }.toList()
            val config = fields.toMap()
            require(fields.size == 3 && config.keys == setOf("enabled", "grpc_authority", "upload_origin") &&
                config["enabled"] == "1")
            val grpc = config.getValue("grpc_authority")
            val origin = config.getValue("upload_origin")
            require(grpc.isNotBlank() && originIsValid(origin))
            val ca = child(provision, "grpc-root-ca.pem")
            val cert = child(provision, "grpc-device-cert.pem")
            val key = child(provision, "grpc-device-key.pem")
            val ssl = tls(child(provision, "upload-root-ca.pem"), child(provision, "upload-device-cert.pem"),
                child(provision, "upload-device-key.pem"))
            val roots = arrayOf(privateDirectory(privateBase, "terminal-logs"), privateDirectory(privateBase, "terminal-diagnostics"))
            val spool = privateDirectory(privateBase, "terminal-file-spool")
            TerminalFileHttpsTransport(arrayOf(grpc, ca.path, cert.path, key.path, origin, spool.path,
                roots[0].path, roots[1].path), origin, ssl)
        }.getOrNull()
    }

    fun upload(
        descriptor: Int,
        destination: String,
        pullId: String,
        credential: String,
        sha256: String,
        size: Long,
        deadlineMs: Long,
        cancelled: () -> Boolean,
    ): String? = runCatching {
        val stillLive = { !cancelled() && System.currentTimeMillis() < deadlineMs }
        require(descriptor >= 0 && pullId != NIL_UUID && uuid.matches(pullId) && grant.matches(credential) &&
            digest.matches(sha256) && size in 0..BODY_LIMIT &&
            destination == "$origin/api/v1/device/terminal-file-pulls/$pullId/upload" && stillLive())
        val connection = URI(destination).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        val stopped = AtomicBoolean()
        val cancellation = thread(name = "terminal-file-upload-cancel", isDaemon = true) {
            try {
                while (!stopped.get()) {
                    if (!stillLive()) {
                        connection.disconnect()
                        return@thread
                    }
                    Thread.sleep(100)
                }
            } catch (_: InterruptedException) {
                // The transfer finished and is joining the watcher.
            }
        }
        try {
            connection.sslSocketFactory = context.socketFactory
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.requestMethod = "PUT"
            connection.doOutput = true
            connection.connectTimeout = 3_000
            val remaining = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(1_000L)
            connection.readTimeout = minOf(remaining, 30_000L).toInt()
            connection.setFixedLengthStreamingMode(size)
            connection.setRequestProperty("Content-Type", "application/octet-stream")
            connection.setRequestProperty("Authorization", "Bearer $credential")
            connection.setRequestProperty("X-Content-SHA256", sha256)
            ParcelFileDescriptor.fromFd(descriptor).use { spool ->
                connection.outputStream.use { output ->
                    val bytes = ByteArray(64 * 1024)
                    var position = 0L
                    while (position < size) {
                        require(stillLive())
                        val count = Os.pread(spool.fileDescriptor, bytes, 0, minOf(size - position, bytes.size.toLong()).toInt(), position)
                        require(count > 0)
                        output.write(bytes, 0, count)
                        position += count
                    }
                }
            }
            require(stillLive() && connection.responseCode == 201)
            connection.inputStream.use { stream ->
                val buffer = ByteArray(512)
                val reply = ByteArrayOutputStream()
                while (true) {
                    require(stillLive())
                    val count = stream.read(buffer)
                    if (count == -1) break
                    require(count > 0 && reply.size() + count <= RESPONSE_LIMIT)
                    reply.write(buffer, 0, count)
                }
                String(reply.toByteArray(), Charsets.UTF_8)
            }
        } finally {
            stopped.set(true)
            cancellation.interrupt()
            cancellation.join()
            connection.disconnect()
        }
    }.getOrNull()
}
