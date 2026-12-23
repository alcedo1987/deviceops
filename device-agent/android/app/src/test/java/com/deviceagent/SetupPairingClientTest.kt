package com.deviceagent

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URL
import java.security.cert.Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

private const val syntheticOrigin = "https://setup.example.test:8443"
private const val syntheticSession = "d0d15e75-ea1b-4e26-803b-64d1963f3a11"
private val syntheticSHA = "a".repeat(64)
private val verify = "v".repeat(43)
private val install = "i".repeat(43)
private val failed = "f".repeat(43)

private fun policy(pin: String = "", verifyCA: (String) -> Unit = {}) =
    SetupPairingPolicy(listOf(syntheticOrigin), "grpc.example.test:9443", "grpc.example.test", pin,
        "b".repeat(64), "", verifyCA)

private fun response(): JSONObject = JSONObject()
    .put("install_session_id", syntheticSession).put("platform", "android").put("bundle_sha256", syntheticSHA)
    .put("installer_key_id", "setup-test").put("installer_key", "s".repeat(43))
    .put("report_verify_token", verify).put("report_install_token", install).put("report_failed_token", failed)
    .put("use_tls", true).put("grpc_address", "grpc.example.test:9443").put("tls_server_name", "grpc.example.test")
    .put("artifact_url", "$syntheticOrigin/setup/api/artifact").put("report_url", "$syntheticOrigin/setup/api/report/$syntheticSession")

private class PairingConnection(
    url: String, private val json: JSONObject, private val status: Int = 200,
    private val cache: String = "no-store", private val media: String = "application/json",
    private val rejectTLS: Boolean = false,
) : HttpsURLConnection(URL(url)) {
    val requestBytes = ByteArrayOutputStream()
    var authorization = ""
    var disconnected = false
    override fun setRequestProperty(key: String, value: String) {
        if (key == "Authorization") authorization = value
        super.setRequestProperty(key, value)
    }
    override fun getOutputStream(): ByteArrayOutputStream {
        if (rejectTLS) throw SSLHandshakeException("synthetic TLS failure")
        return requestBytes
    }
    override fun getInputStream() = ByteArrayInputStream(json.toString().toByteArray())
    override fun getResponseCode() = status
    override fun getContentType() = media
    override fun getHeaderField(name: String?) = if (name == "Cache-Control") cache else null
    override fun connect() = Unit
    override fun disconnect() { disconnected = true }
    override fun usingProxy() = false
    override fun getCipherSuite() = "synthetic"
    override fun getLocalCertificates(): Array<Certificate> = emptyArray()
    override fun getServerCertificates(): Array<Certificate> = emptyArray()
}

class SetupPairingClientTest {
    @Test fun originsRejectBypassAndPreservePortOwnership() {
        val trust = policy()
        assertEquals(syntheticOrigin, trust.origin("HTTPS://SETUP.EXAMPLE.TEST:8443/"))
        assertEquals("https://setup.example.test", normalizeSetupOrigin("https://setup.example.test:443"))
        for (value in listOf("http://setup.example.test:8443", "https://setup.example.test",
            "https://setup.example.test:8443/else", "https://setup.example.test:8443/?a=x",
            "https://setup.example.test:8443/#s", "https://user@setup.example.test:8443",
            "https://setup.example.test:8443.evil.test", "https://setup.example.test.:8443",
            "https://setup.example.test:8443/%2f", "https://setup.example.test:8443\\path",
            "https://setup.example.test:00000", "https://setup.example.test:65536")) {
            assertNull("invalid origin was accepted", trust.origin(value))
        }
    }

    @Test fun receiptAndCodeAreExplicitAndBound() {
        val text = """{"install_session_id":"$syntheticSession","pairing_ticket":"$verify"}"""
        val receipt = requireNotNull(setupReceipt(text))
        assertEquals(syntheticSession, receipt.session)
        assertEquals(verify, receipt.ticket)
        assertNull(setupReceipt(text.dropLast(1) + ""","install_session_id":"$syntheticSession"}"""))
        assertNull(setupReceipt(text.replace(syntheticSession, "00000000-0000-0000-0000-000000000000")))
        assertEquals("ABC234", normalizeSetupSecurityCode("abc-234"))
        assertEquals("ABC234", normalizeSetupSecurityCode("    abc-234     "))
        assertEquals("234567", normalizeSetupSecurityCode("234567"))
        assertNull(normalizeSetupSecurityCode("R8EW-263L"))
        assertNull(normalizeSetupSecurityCode("AB C-234"))
        assertNull(normalizeSetupSecurityCode("ABC-１２３"))
        assertNull(normalizeSetupSecurityCode("ABO-234"))
    }

    @Test fun replyMustMatchPairingAndLocalTrustProfile() {
        val trust = policy()
        assertEquals(syntheticSHA, decodePairingResponse(trust, syntheticOrigin, syntheticSession, syntheticSHA, response()).apkSHA)
        val substitutions = listOf(
            "platform" to "linux", "use_tls" to false, "grpc_address" to "grpc.example.test:9090",
            "tls_server_name" to "other.example.test", "ca_pem" to "unauthorized", "bundle_sha256" to "c".repeat(64),
            "report_url" to "https://other.example.test/setup/api/report/$syntheticSession",
            "report_install_token" to verify, "installer_key" to 123,
        )
        for ((key, value) in substitutions) {
            assertThrows(SetupRequestFailure::class.java) {
                decodePairingResponse(trust, syntheticOrigin, syntheticSession, syntheticSHA, response().put(key, value))
            }
        }
        val pinnedPEM = "synthetic pre-approved CA bytes"
        var inspected = false
        val pinned = policy(setupDigest(pinnedPEM.toByteArray())) { inspected = it == pinnedPEM }
        assertThrows(SetupRequestFailure::class.java) {
            decodePairingResponse(pinned, syntheticOrigin, syntheticSession, syntheticSHA, response())
        }
        decodePairingResponse(pinned, syntheticOrigin, syntheticSession, syntheticSHA, response().put("ca_pem", pinnedPEM))
        assertTrue(inspected)
    }

    @Test fun pairAndReportUseIndependentTicketsAndMinimalBodies() {
        var connection: PairingConnection? = null
        val client = SetupPairingClient(policy()) { url ->
            val response = if (url.endsWith("/pair")) response() else JSONObject().put("install_session_id", syntheticSession)
                .put("stage", "verify").put("expires_at", "2026-11-27T12:00:00.123456Z")
            PairingConnection(url, response).also { connection = it }
        }
        val material = client.pair(syntheticOrigin, "ABC-234", SetupPairingReceipt(syntheticSession, "p".repeat(43)), syntheticSHA)
        val first = requireNotNull(connection)
        assertEquals("POST", first.requestMethod)
        assertEquals("$syntheticOrigin/setup/api/android/pair", first.url.toString())
        assertEquals("Bearer " + "p".repeat(43), first.authorization)
        assertFalse(first.instanceFollowRedirects)
        assertFalse(first.useCaches)
        assertTrue(first.disconnected)
        val body = JSONObject(first.requestBytes.toString("UTF-8"))
        assertEquals(setOf("install_session_id", "code", "apk_sha256"), body.keys().asSequence().toSet())
        assertEquals("ABC234", body.getString("code"))
        assertEquals(syntheticSHA, body.getString("apk_sha256"))
        val event = "d0d15e75-ea1b-4e26-803b-64d1963f3a12"
        assertEquals(setupTimestamp("2026-11-27T12:00:00Z"), client.report(material, SetupReportStage.VERIFY, event))
        val check = requireNotNull(connection)
        assertEquals("$syntheticOrigin/setup/api/report/$syntheticSession", check.url.toString())
        assertEquals("Bearer $verify", check.authorization)
        val report = JSONObject(check.requestBytes.toString("UTF-8"))
        assertEquals(setOf("event_id", "stage", "bundle_sha256"), report.keys().asSequence().toSet())
        assertEquals(event, report.getString("event_id"))
    }

    @Test fun forbiddenTransportDoesNotRetryOrRedirect() {
        var calls = 0
        val receipt = SetupPairingReceipt(syntheticSession, "p".repeat(43))
        val redirect = SetupPairingClient(policy()) { url -> calls++; PairingConnection(url, response(), status = 307) }
        assertThrows(SetupRequestFailure::class.java) {
            redirect.pair("https://other.example.test", "ABC234", receipt, syntheticSHA)
        }
        assertEquals(0, calls)
        assertFalse(assertThrows(SetupRequestFailure::class.java) {
            redirect.pair(syntheticOrigin, "ABC234", receipt, syntheticSHA)
        }.retryable)
        assertEquals(1, calls)
        for (factory in listOf<(String) -> HttpsURLConnection>(
            { url -> PairingConnection(url, response(), rejectTLS = true) },
            { url -> PairingConnection(url, response(), cache = "public") },
            { url -> PairingConnection(url, response(), media = "text/html") })) {
            assertFalse(assertThrows(SetupRequestFailure::class.java) {
                SetupPairingClient(policy(), factory).pair(syntheticOrigin, "ABC234", receipt, syntheticSHA)
            }.retryable)
        }
    }
}
