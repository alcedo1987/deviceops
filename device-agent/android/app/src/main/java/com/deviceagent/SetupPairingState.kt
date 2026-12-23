package com.deviceagent

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal val setupPairingMode: Boolean get() = BuildConfig.SETUP_PAIRING && !BuildConfig.PROTECTED_RECOVERY_LAB

internal fun currentSetupPolicy(context: Context): SetupPairingPolicy {
    val ca = android.util.Base64.decode(context.getString(R.string.deviceops_setup_https_ca_base64), android.util.Base64.DEFAULT)
    return SetupPairingPolicy(
        BuildConfig.SETUP_ORIGINS.split(',').map(String::trim),
        context.getString(R.string.deviceops_setup_grpc_address), context.getString(R.string.deviceops_setup_tls_server_name),
        context.getString(R.string.deviceops_setup_grpc_ca_sha256), context.getString(R.string.deviceops_setup_apk_signer_sha256),
        ca.toString(Charsets.US_ASCII),
    )
}

@Suppress("DEPRECATION")
internal fun installedSetupAPKSHA(context: Context, approvedSigner: String): String {
    require(context.packageName == BuildConfig.APPLICATION_ID && setupSHA.matches(approvedSigner))
    val manager = context.packageManager
    val flags = if (Build.VERSION.SDK_INT >= 28) android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        else android.content.pm.PackageManager.GET_SIGNATURES
    val info = manager.getPackageInfo(BuildConfig.APPLICATION_ID, flags)
    val installed = requireNotNull(info.applicationInfo)
    require(info.packageName == BuildConfig.APPLICATION_ID && installed.packageName == BuildConfig.APPLICATION_ID)
    val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
    val signer = requireNotNull(signatures?.singleOrNull())
    require(setupDigest(signer.toByteArray()) == approvedSigner)
    require(info.splitNames.isNullOrEmpty() && installed.splitSourceDirs.isNullOrEmpty() &&
        context.applicationInfo.splitSourceDirs.isNullOrEmpty() && installed.sourceDir == context.applicationInfo.sourceDir)
    val apk = File(installed.sourceDir)
    require(apk.isFile && apk.length() in 1..SETUP_APK_MAX_BYTES)
    val digest = MessageDigest.getInstance("SHA-256")
    val expected = apk.length()
    var total = 0L
    apk.inputStream().use { source ->
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val count = source.read(buffer)
            if (count < 0) break
            total += count
            require(total <= SETUP_APK_MAX_BYTES)
            digest.update(buffer, 0, count)
        }
    }
    require(total == expected)
    return setupHex(digest.digest())
}

internal enum class SetupStep { VERIFY, INSTALL, ENROLL }
internal enum class SetupClosed { FAILED, EXPIRED, REVOKED }

internal sealed interface SetupPairingState {
    object Empty : SetupPairingState
    object Unavailable : SetupPairingState

    data class Pending(
        val revision: String, val material: SetupPairingMaterial, val deadline: Long,
        val verifyEvent: String, val installEvent: String, val failedEvent: String, val step: SetupStep = SetupStep.VERIFY,
        val shortCode: String = "",
    ) : SetupPairingState {
        override fun toString(): String = "SetupPairingState.Pending"
    }

    data class Active(
        val revision: String, val origin: String, val profile: SetupTLSProfile, val device: String, val token: String,
    ) : SetupPairingState {
        override fun toString(): String = "SetupPairingState.Active"
    }

    data class Closed(val revision: String, val reason: SetupClosed) : SetupPairingState
}

private const val SETUP_LOCAL_WAIT_MS = 15 * 60 * 1000L
internal fun initialSetupPending(material: SetupPairingMaterial, now: Long): SetupPairingState.Pending =
    SetupPairingState.Pending(UUID.randomUUID().toString(), material, now + SETUP_LOCAL_WAIT_MS,
        UUID.randomUUID().toString(), UUID.randomUUID().toString(), UUID.randomUUID().toString())

internal fun setupReportAdvanced(
    pending: SetupPairingState.Pending, stage: SetupReportStage, expiry: Long, now: Long,
): SetupPairingState.Pending? {
    val deadline = minOf(pending.deadline, expiry)
    if (now >= deadline) return null
    val next = when (stage) {
        SetupReportStage.VERIFY -> if (pending.step == SetupStep.VERIFY) SetupStep.INSTALL else null
        SetupReportStage.INSTALL -> if (pending.step == SetupStep.INSTALL) SetupStep.ENROLL else null
        SetupReportStage.FAILED -> null
    } ?: return null
    return pending.copy(deadline = deadline, step = next)
}

internal fun pendingSetupApproval(
    pending: SetupPairingState.Pending, code: String, token: String,
): SetupPairingState.Pending? {
    if (pending.step != SetupStep.ENROLL || token.isNotEmpty() || !setupDeviceCode.matches(code)) return null
    return if (pending.shortCode == code) pending else pending.copy(shortCode = code)
}

internal fun activeSetupIdentity(
    pending: SetupPairingState.Pending, device: String, token: String, now: Long,
): SetupPairingState.Active? = if (pending.step == SetupStep.ENROLL && now < pending.deadline &&
    setupDeviceID.matches(device) && setupTicket.matches(token)) {
    SetupPairingState.Active(pending.revision, pending.material.origin, pending.material.profile, device, token)
} else null

internal fun mayBeginSetupPairing(state: SetupPairingState): Boolean =
    state === SetupPairingState.Empty || state is SetupPairingState.Closed

private fun setupStateRevision(state: SetupPairingState): String? = when (state) {
    is SetupPairingState.Pending -> state.revision
    is SetupPairingState.Active -> state.revision
    is SetupPairingState.Closed -> state.revision
    else -> null
}

internal fun setupStateMatches(current: SetupPairingState, expected: SetupPairingState): Boolean =
    setupStateRevision(current) == setupStateRevision(expected) && when (current) {
        is SetupPairingState.Pending -> expected is SetupPairingState.Pending && current.step == expected.step
        is SetupPairingState.Active -> expected is SetupPairingState.Active
        is SetupPairingState.Closed -> expected is SetupPairingState.Closed && current.reason == expected.reason
        else -> current === expected
    }

internal object SetupPairingStateCodec {
    fun encode(state: SetupPairingState): ByteArray {
        val json = JSONObject().put("version", 1)
        when (state) {
            is SetupPairingState.Pending -> {
                val m = state.material
                json.put("kind", "pending").put("revision", state.revision).put("origin", m.origin)
                    .put("session", m.session).put("apk_sha", m.apkSHA).put("installer_id", m.installerKeyId)
                    .put("installer_key", m.installerKey).put("verify_ticket", m.verifyTicket)
                    .put("install_ticket", m.installTicket).put("failed_ticket", m.failedTicket)
                    .put("verify_event", state.verifyEvent).put("install_event", state.installEvent)
                    .put("failed_event", state.failedEvent).put("step", state.step.name)
                    .put("deadline", state.deadline).put("short_code", state.shortCode)
                putProfile(json, m.profile)
            }
            is SetupPairingState.Active -> {
                json.put("kind", "active").put("revision", state.revision).put("origin", state.origin)
                    .put("device", state.device).put("token", state.token)
                putProfile(json, state.profile)
            }
            is SetupPairingState.Closed -> json.put("kind", "closed").put("revision", state.revision).put("reason", state.reason.name)
            else -> error("SETUP_STATE_UNSUPPORTED")
        }
        return json.toString().toByteArray(Charsets.UTF_8)
    }

    private fun putProfile(json: JSONObject, tls: SetupTLSProfile) {
        json.put("host", tls.host).put("port", tls.port).put("tls_name", tls.serverName).put("ca", tls.caPEM)
    }

    fun decode(raw: ByteArray, policy: SetupPairingPolicy): SetupPairingState {
        val json = JSONObject(raw.toString(Charsets.UTF_8))
        require(json.getInt("version") == 1)
        fun id(key: String) = json.getString(key).also { require(isSetupID(it)) }
        fun field(key: String, regex: Regex) = json.getString(key).also { require(regex.matches(it)) }
        fun profile(): SetupTLSProfile {
            val host = json.getString("host")
            val port = json.getInt("port")
            val name = json.getString("tls_name")
            val ca = json.getString("ca")
            return requireNotNull(policy.profile(if (':' in host) "[$host]:$port" else "$host:$port", name, ca))
        }
        fun origin() = json.getString("origin").also { require(policy.origin(it) == it) }
        val revision = id("revision")
        return when (json.getString("kind")) {
            "pending" -> {
                require(!json.has("token") || json.opt("token") == "")
                val material = SetupPairingMaterial(id("session"), origin(), field("apk_sha", setupSHA), profile(),
                    field("installer_id", setupKeyID), field("installer_key", setupInstallerKey),
                    field("verify_ticket", setupTicket), field("install_ticket", setupTicket), field("failed_ticket", setupTicket))
                val deadline = json.getLong("deadline").also { require(it > 0) }
                val step = SetupStep.valueOf(json.getString("step"))
                val code = json.getString("short_code")
                require(code.isEmpty() || (step == SetupStep.ENROLL && setupDeviceCode.matches(code)))
                SetupPairingState.Pending(revision, material, deadline, id("verify_event"), id("install_event"), id("failed_event"),
                    step, code)
            }
            "active" -> SetupPairingState.Active(revision, origin(), profile(), field("device", setupDeviceID), field("token", setupTicket))
            "closed" -> SetupPairingState.Closed(revision, SetupClosed.valueOf(json.getString("reason")))
            else -> error("SETUP_STATE_UNSUPPORTED")
        }
    }
}

internal class SetupPairingVault(context: Context, private val policy: SetupPairingPolicy) {
    private val directory = context.noBackupFilesDir
    private val encrypted = AtomicFile(File(directory, "deviceops-setup-v1.enc"))
    private val caFile = AtomicFile(File(directory, "deviceops-setup-ca.pem"))
    private val rejected = AtomicFile(File(directory, "deviceops-setup-rejected-v1"))
    private val keystoreName = "AndroidKeyStore"
    private val alias = "deviceops_setup_state_v1"

    fun read(): SetupPairingState = synchronized(enrollmentConfigurationLock) { readLocked() }

    fun begin(pending: SetupPairingState.Pending): Boolean = synchronized(enrollmentConfigurationLock) {
        mayBeginSetupPairing(readLocked()) && saveLocked(pending)
    }

    fun replace(expected: SetupPairingState, next: SetupPairingState): Boolean = synchronized(enrollmentConfigurationLock) {
        setupStateMatches(readLocked(), expected) && setupStateRevision(expected) == setupStateRevision(next) && saveLocked(next)
    }

    fun revoke(revision: String): Boolean = synchronized(enrollmentConfigurationLock) {
        val active = readLocked() as? SetupPairingState.Active ?: return@synchronized false
        if (active.revision != revision) return@synchronized false
        // Persist the revision fence first, independently of the encrypted rewrite.
        val marked = runCatching {
            val file = rejected.startWrite()
            try {
                file.write(revisionDigest(revision).toByteArray(Charsets.US_ASCII))
                file.fd.sync()
                rejected.finishWrite(file)
            } catch (error: Exception) {
                rejected.failWrite(file)
                throw error
            }
        }.isSuccess
        if (!saveLocked(SetupPairingState.Closed(revision, SetupClosed.REVOKED)) && !marked) {
            runCatching {
                val store = KeyStore.getInstance(keystoreName).apply { load(null) }
                store.deleteEntry(alias)
            }
            encrypted.delete()
        }
        caFile.delete()
        true
    }

    private fun revisionDigest(revision: String) = setupDigest(("deviceops/setup/revoked/v1:" + revision).toByteArray(Charsets.US_ASCII))

    private fun activeIfNotRejected(state: SetupPairingState): SetupPairingState {
        if (state !is SetupPairingState.Active) return state
        val digest = try {
            rejected.openRead().use { file ->
                val value = ByteArray(64)
                var length = 0
                while (length < value.size) {
                    val count = file.read(value, length, value.size - length)
                    if (count < 0) break
                    length += count
                }
                if (length != value.size || file.read() != -1) return SetupPairingState.Unavailable
                value.toString(Charsets.US_ASCII)
            }
        } catch (_: java.io.FileNotFoundException) {
            return if (rejected.baseFile.exists()) SetupPairingState.Unavailable else state
        } catch (_: Exception) {
            return SetupPairingState.Unavailable
        }
        if (!setupSHA.matches(digest)) return SetupPairingState.Unavailable
        return if (digest == revisionDigest(state.revision)) SetupPairingState.Closed(state.revision, SetupClosed.REVOKED) else state
    }

    fun trustedCA(profile: SetupTLSProfile): String = synchronized(enrollmentConfigurationLock) {
        require(policy.validateStored(profile))
        val pem = profile.caPEM.ifEmpty(::setupPlatformCAPEM).toByteArray(Charsets.US_ASCII)
        require(pem.size in 1..512 * 1024)
        if (caFile.baseFile.length() != pem.size.toLong() || !runCatching { caFile.readFully().contentEquals(pem) }.getOrDefault(false)) {
            val file = caFile.startWrite()
            try { file.write(pem); file.fd.sync(); caFile.finishWrite(file) }
            catch (error: Exception) { caFile.failWrite(file); throw error }
        }
        caFile.baseFile.absolutePath
    }

    private fun key(create: Boolean): SecretKey? {
        val store = KeyStore.getInstance(keystoreName).apply { load(null) }
        val present = store.getKey(alias, null)
        if (present is SecretKey) return present
        if (present != null || !create) return null
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, keystoreName).apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setKeySize(256).build())
        }.generateKey()
    }

    private fun readLocked(): SetupPairingState {
        val bytes = try {
            encrypted.openRead().use { input ->
                val buffer = ByteArray(32769)
                var length = 0
                while (length < buffer.size) {
                    val count = input.read(buffer, length, buffer.size - length)
                    if (count < 0) break
                    length += count
                }
                buffer.copyOf(length)
            }
        } catch (_: java.io.FileNotFoundException) {
            return if (encrypted.baseFile.exists()) SetupPairingState.Unavailable else SetupPairingState.Empty
        } catch (_: Exception) { return SetupPairingState.Unavailable }
        if (bytes.size !in 29..32768 || bytes[0] != 1.toByte()) return SetupPairingState.Unavailable
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val secret = key(false) ?: return SetupPairingState.Unavailable
            cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, bytes, 1, 12))
            cipher.updateAAD("DeviceOps/AndroidSetupState/v1".toByteArray(Charsets.US_ASCII))
            val clear = cipher.doFinal(bytes, 13, bytes.size - 13)
            try { activeIfNotRejected(SetupPairingStateCodec.decode(clear, policy)) } finally { clear.fill(0) }
        } catch (_: Exception) { SetupPairingState.Unavailable }
    }

    private fun saveLocked(state: SetupPairingState): Boolean {
        var stream: java.io.FileOutputStream? = null
        return try {
            val secret = key(!encrypted.baseFile.exists()) ?: return false
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secret)
            require(cipher.iv.size == 12)
            cipher.updateAAD("DeviceOps/AndroidSetupState/v1".toByteArray(Charsets.US_ASCII))
            val clear = SetupPairingStateCodec.encode(state)
            val ciphertext = try { cipher.doFinal(clear) } finally { clear.fill(0) }
            require(ciphertext.size <= 32768 - 13)
            stream = encrypted.startWrite()
            stream.write(1)
            stream.write(cipher.iv)
            stream.write(ciphertext)
            stream.fd.sync()
            encrypted.finishWrite(stream)
            if (state is SetupPairingState.Closed) caFile.delete()
            true
        } catch (_: Exception) {
            if (stream != null) encrypted.failWrite(stream)
            false
        }
    }
}
