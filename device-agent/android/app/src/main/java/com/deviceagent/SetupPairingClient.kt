package com.deviceagent

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Proxy
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.ParsePosition
import java.text.SimpleDateFormat
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.json.JSONObject

internal const val SETUP_APK_MAX_BYTES = 100L * 1024L * 1024L
internal val setupID = Regex("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
internal val setupSHA = Regex("[a-f0-9]{64}")
internal val setupTicket = Regex("[A-Za-z0-9_-]{43,64}")
internal val setupKeyID = Regex("[A-Za-z0-9_-]{1,80}")
internal val setupInstallerKey = Regex("[A-Za-z0-9_-]{16,160}")
internal val setupDeviceID = Regex("[A-Za-z0-9._:-]{1,80}")
// Match enrollment_manager.cc::short_registration_code exactly.
internal val setupDeviceCode = Regex("[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}")

private val ipv6Text = Regex("[0-9a-fA-F:.]{2,45}")
private val dnsLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
private val securityCode = Regex("[23456789ABCDEFGHJKMNPQRSTVWXYZ]{3}-?[23456789ABCDEFGHJKMNPQRSTVWXYZ]{3}")
private val receiptShape = Regex("""\s*\{\s*"install_session_id"\s*:\s*"([a-f0-9-]{36})"\s*,\s*"pairing_ticket"\s*:\s*"([A-Za-z0-9_-]{43,64})"\s*\}\s*""")
private val stamp = Regex("""(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})""")
private val certBlock = Regex("""-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----(?:\r?\n|$)""")

internal fun isSetupID(value: String): Boolean =
    setupID.matches(value) && value != "00000000-0000-0000-0000-000000000000"

internal fun setupHex(bytes: ByteArray): String = buildString(bytes.size * 2) {
    val hex = "0123456789abcdef"
    for (byte in bytes) {
        val value = byte.toInt() and 0xff
        append(hex[value ushr 4]).append(hex[value and 15])
    }
}

internal fun setupDigest(bytes: ByteArray): String = setupHex(MessageDigest.getInstance("SHA-256").digest(bytes))

internal fun normalizeSetupSecurityCode(value: String): String? =
    value.trim().uppercase(Locale.ROOT).takeIf { value.all { ch -> ch.code < 128 } && securityCode.matches(it) }?.replace("-", "")

internal fun setupTimestamp(value: String): Long? {
    val parts = stamp.matchEntire(value) ?: return null
    val base = parts.groupValues[1] + parts.groupValues[2]
    val parser = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssXXX", Locale.ROOT).apply { isLenient = false }
    val position = ParsePosition(0)
    val date = parser.parse(base, position)
    return date?.time?.takeIf { position.index == base.length }
}

private fun canonicalSetupHost(value: String): String? {
    val host = value.removeSurrounding("[", "]")
    if (':' in host) {
        if (!ipv6Text.matches(host)) return null
        val raw = runCatching { InetAddress.getByName(host) }.getOrNull() as? Inet6Address ?: return null
        // getByName here receives only a numeric IPv6 literal, never a DNS name.
        return raw.hostAddress?.lowercase(Locale.ROOT)
    }
    if (value != host || host.length !in 1..253 || host.split('.').any { !dnsLabel.matches(it) }) return null
    if (host.all { it == '.' || it in '0'..'9' }) {
        val pieces = host.split('.')
        if (pieces.size != 4 || pieces.any { it.length > 3 || it != it.toIntOrNull()?.toString() ||
                (it.toIntOrNull() ?: -1) !in 0..255 }) return null
    }
    return host.lowercase(Locale.ROOT)
}

private fun setupAuthority(host: String, port: Int): String = if (':' in host) "[$host]:$port" else "$host:$port"

internal fun normalizeSetupOrigin(value: String): String? {
    if (value.length !in 1..256 || value.any { it.code !in 33..126 || it == '\\' }) return null
    val uri = runCatching { URI(value) }.getOrNull() ?: return null
    if (!uri.scheme.equals("https", ignoreCase = true) || uri.rawUserInfo != null || uri.rawQuery != null ||
        uri.rawFragment != null || (uri.rawPath != "" && uri.rawPath != "/") || uri.rawAuthority?.endsWith(':') != false) return null
    val host = uri.host?.let(::canonicalSetupHost) ?: return null
    val port = if (uri.port == -1) 443 else uri.port
    if (port !in 1..65535) return null
    return "https://" + if (port == 443) (if (':' in host) "[$host]" else host) else setupAuthority(host, port)
}

internal class SetupTLSProfile(val host: String, val port: Int, val serverName: String, val caPEM: String) {
    override fun toString(): String = "SetupTLSProfile"
}

private fun parseSetupGrpcAddress(raw: String): Pair<String, Int>? {
    if (raw.length !in 3..300 || raw.any { it.code !in 33..126 || it == '\\' }) return null
    val uri = runCatching { URI("https://$raw") }.getOrNull() ?: return null
    if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null || uri.rawPath != "" ||
        uri.port !in 1..65535) return null
    val host = uri.host?.let(::canonicalSetupHost) ?: return null
    return host to uri.port
}

internal fun setupRootCertificates(pem: String): List<X509Certificate> {
    require(pem.length in 1..16384)
    val matches = certBlock.findAll(pem).toList()
    require(matches.isNotEmpty() && matches.size <= 8 && certBlock.replace(pem, "").isBlank())
    val factory = CertificateFactory.getInstance("X.509")
    return matches.map { match ->
        val cert = factory.generateCertificate(ByteArrayInputStream(match.value.toByteArray(Charsets.US_ASCII))) as X509Certificate
        cert.checkValidity()
        require(cert.basicConstraints >= 0)
        cert
    }
}

internal class SetupPairingPolicy(
    origins: List<String>, grpcAddress: String, serverName: String, private val grpcCAPin: String,
    val apkSignerSHA: String, val httpsCAPEM: String,
    private val validateCA: (String) -> Unit = { setupRootCertificates(it); Unit },
) {
    val trustedOrigins = origins.map { requireNotNull(normalizeSetupOrigin(it)) }.toSet()
    private val expectedAddress = requireNotNull(parseSetupGrpcAddress(grpcAddress))
    private val expectedServerName = requireNotNull(canonicalSetupHost(serverName))

    init {
        require(trustedOrigins.size in 1..8 && origins.size == trustedOrigins.size)
        require(setupSHA.matches(apkSignerSHA))
        require(grpcCAPin.isEmpty() || setupSHA.matches(grpcCAPin))
        if (httpsCAPEM.isNotEmpty()) validateCA(httpsCAPEM)
    }

    fun origin(raw: String): String? = normalizeSetupOrigin(raw)?.takeIf { it in trustedOrigins }

    fun profile(address: String, name: String, caPEM: String): SetupTLSProfile? {
        if (parseSetupGrpcAddress(address) != expectedAddress || canonicalSetupHost(name) != expectedServerName) return null
        if (grpcCAPin.isEmpty() != caPEM.isEmpty() || caPEM.length > 16384) return null
        if (caPEM.isNotEmpty()) {
            if (setupDigest(caPEM.toByteArray(Charsets.UTF_8)) != grpcCAPin) return null
            if (runCatching { validateCA(caPEM) }.isFailure) return null
        }
        return SetupTLSProfile(expectedAddress.first, expectedAddress.second, expectedServerName, caPEM)
    }

    fun validateStored(profile: SetupTLSProfile): Boolean =
        profile(setupAuthority(profile.host, profile.port), profile.serverName, profile.caPEM) != null
}

internal class SetupPairingReceipt(val session: String, val ticket: String) {
    override fun toString(): String = "SetupPairingReceipt"
}

internal fun setupReceipt(value: String): SetupPairingReceipt? {
    if (value.length > 256) return null
    val match = receiptShape.matchEntire(value) ?: return null
    val session = match.groupValues[1].takeIf(::isSetupID) ?: return null
    return SetupPairingReceipt(session, match.groupValues[2])
}

internal class SetupPairingMaterial(
    val session: String, val origin: String, val apkSHA: String, val profile: SetupTLSProfile,
    val installerKeyId: String, val installerKey: String, val verifyTicket: String,
    val installTicket: String, val failedTicket: String,
) {
    override fun toString(): String = "SetupPairingMaterial"
}

internal enum class SetupReportStage(val wire: String) { VERIFY("verify"), INSTALL("install"), FAILED("failed") }
internal enum class SetupFailure(val wire: String) { VERIFY("verify_failed"), INSTALL("install_failed"), START("start_failed"), TIMEOUT("timeout") }

internal class SetupRequestFailure(val retryable: Boolean) : Exception("SETUP_REQUEST_FAILED")

internal fun setupTrustManagers(pem: String = ""): Array<javax.net.ssl.TrustManager> {
    val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    val roots = if (pem.isEmpty()) null else KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null)
        setupRootCertificates(pem).forEachIndexed { index, cert -> setCertificateEntry("setup-root-$index", cert) }
    }
    factory.init(roots)
    return factory.trustManagers
}

internal fun setupPlatformCAPEM(): String {
    val trust = setupTrustManagers().filterIsInstance<X509TrustManager>().single()
    val buffer = StringBuilder()
    for (cert in trust.acceptedIssuers) {
        if (cert.basicConstraints < 0 || runCatching { cert.checkValidity() }.isFailure) continue
        buffer.append("-----BEGIN CERTIFICATE-----\n")
        // Android Base64 is available on API 24 without core-library desugaring.
        android.util.Base64.encodeToString(cert.encoded, android.util.Base64.NO_WRAP).chunked(64)
            .forEach { buffer.append(it).append('\n') }
        buffer.append("-----END CERTIFICATE-----\n")
        require(buffer.length <= 512 * 1024)
    }
    require(buffer.isNotEmpty())
    return buffer.toString()
}

internal class SetupPairingClient(
    private val policy: SetupPairingPolicy,
    private val connect: (String) -> HttpsURLConnection = { path ->
        URI(path).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
    },
) {
    private val socketFactory: SSLSocketFactory? by lazy {
        if (policy.httpsCAPEM.isEmpty()) null else SSLContext.getInstance("TLS").apply {
            init(null, setupTrustManagers(policy.httpsCAPEM), null)
        }.socketFactory
    }

    fun pair(rawOrigin: String, code: String, receipt: SetupPairingReceipt, apkSHA: String): SetupPairingMaterial {
        val origin = policy.origin(rawOrigin) ?: throw SetupRequestFailure(false)
        val canonicalCode = normalizeSetupSecurityCode(code) ?: throw SetupRequestFailure(false)
        if (!isSetupID(receipt.session) || !setupTicket.matches(receipt.ticket) || !setupSHA.matches(apkSHA)) {
            throw SetupRequestFailure(false)
        }
        val body = JSONObject().put("install_session_id", receipt.session).put("code", canonicalCode).put("apk_sha256", apkSHA)
        val result = post(origin + "/setup/api/android/pair", receipt.ticket, body)
        return decodePairingResponse(policy, origin, receipt.session, apkSHA, result)
    }

    fun report(material: SetupPairingMaterial, stage: SetupReportStage, event: String, failure: SetupFailure? = null): Long {
        if (policy.origin(material.origin) != material.origin || !isSetupID(material.session) || !isSetupID(event) ||
            (stage == SetupReportStage.FAILED) != (failure != null)) throw SetupRequestFailure(false)
        val ticket = when (stage) {
            SetupReportStage.VERIFY -> material.verifyTicket
            SetupReportStage.INSTALL -> material.installTicket
            SetupReportStage.FAILED -> material.failedTicket
        }
        val body = JSONObject().put("event_id", event).put("stage", stage.wire)
        if (stage == SetupReportStage.VERIFY) body.put("bundle_sha256", material.apkSHA)
        if (failure != null) body.put("reason_code", failure.wire)
        val reply = post(material.origin + "/setup/api/report/" + material.session, ticket, body)
        if (reply.opt("install_session_id") != material.session || reply.opt("stage") != stage.wire) throw SetupRequestFailure(false)
        return (reply.opt("expires_at") as? String)?.let(::setupTimestamp) ?: throw SetupRequestFailure(false)
    }

    private fun post(url: String, ticket: String, body: JSONObject): JSONObject {
        if (!setupTicket.matches(ticket)) throw SetupRequestFailure(false)
        val bytes = body.toString().toByteArray(Charsets.UTF_8)
        if (bytes.size > 1024) throw SetupRequestFailure(false)
        val connection = try { connect(url) } catch (_: IOException) { throw SetupRequestFailure(true) }
        try {
            connection.instanceFollowRedirects = false
            connection.requestMethod = "POST"
            connection.useCaches = false
            connection.connectTimeout = 5000
            connection.readTimeout = 5000
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("Authorization", "Bearer $ticket")
            // Never modify the platform HTTPS HostnameVerifier.
            socketFactory?.let { connection.sslSocketFactory = it }
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(bytes.size)
            connection.outputStream.use { it.write(bytes) }
            val status = connection.responseCode
            if (status != 200) throw SetupRequestFailure(status in 500..599 || status == 429 || status == 408)
            val type = connection.contentType.orEmpty().substringBefore(';').trim()
            if (!type.equals("application/json", ignoreCase = true) ||
                !connection.getHeaderField("Cache-Control").orEmpty().split(',').any { it.trim().equals("no-store", true) } ||
                connection.contentLength > 32768) throw SetupRequestFailure(false)
            val payload = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(2048)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (output.size() + count > 32768) throw SetupRequestFailure(false)
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            return try {
                val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(payload)).toString()
                val parser = org.json.JSONTokener(text)
                val value = parser.nextValue() as? JSONObject ?: throw SetupRequestFailure(false)
                if (parser.nextClean() != '\u0000') throw SetupRequestFailure(false)
                value
            } catch (_: Exception) { throw SetupRequestFailure(false) }
        } catch (failure: SetupRequestFailure) {
            throw failure
        } catch (_: SSLException) {
            throw SetupRequestFailure(false)
        } catch (_: IOException) {
            throw SetupRequestFailure(true)
        } finally {
            bytes.fill(0)
            connection.disconnect()
        }
    }
}

internal fun decodePairingResponse(
    policy: SetupPairingPolicy, origin: String, session: String, apkSHA: String, reply: JSONObject,
): SetupPairingMaterial {
    val allowed = setOf("install_session_id", "platform", "bundle_sha256", "installer_key_id", "installer_key",
        "report_verify_token", "report_install_token", "report_failed_token", "use_tls", "grpc_address",
        "tls_server_name", "ca_pem", "artifact_url", "report_url")
    fun field(key: String, pattern: Regex): String =
        (reply.opt(key) as? String)?.takeIf { pattern.matches(it) } ?: throw SetupRequestFailure(false)
    if (reply.keys().asSequence().any { it !in allowed } || policy.origin(origin) != origin ||
        reply.opt("install_session_id") != session || !isSetupID(session) ||
        reply.opt("platform") != "android" || reply.opt("use_tls") != true ||
        !setupSHA.matches(apkSHA) || reply.opt("bundle_sha256") != apkSHA ||
        reply.opt("artifact_url") != "$origin/setup/api/artifact" || reply.opt("report_url") != "$origin/setup/api/report/$session") {
        throw SetupRequestFailure(false)
    }
    val ca = if (reply.has("ca_pem")) reply.opt("ca_pem") as? String ?: throw SetupRequestFailure(false) else ""
    val address = reply.opt("grpc_address") as? String ?: throw SetupRequestFailure(false)
    val name = reply.opt("tls_server_name") as? String ?: throw SetupRequestFailure(false)
    val tls = policy.profile(address, name, ca) ?: throw SetupRequestFailure(false)
    val verify = field("report_verify_token", setupTicket)
    val install = field("report_install_token", setupTicket)
    val failed = field("report_failed_token", setupTicket)
    if (setOf(verify, install, failed).size != 3) throw SetupRequestFailure(false)
    return SetupPairingMaterial(session, origin, apkSHA, tls, field("installer_key_id", setupKeyID),
        field("installer_key", setupInstallerKey), verify, install, failed)
}
