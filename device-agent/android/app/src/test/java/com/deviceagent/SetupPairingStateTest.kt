package com.deviceagent

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

private const val approvedOrigin = "https://setup.example.test"
private const val session = "0b7af0eb-af33-4b18-a39f-552f4a8eaf12"
private val apkSHA = "a".repeat(64)
private val approvedPolicy = SetupPairingPolicy(listOf(approvedOrigin), "grpc.example.test:9443", "grpc.example.test",
    "", "b".repeat(64), "")
private val enrolledAt = 1_800_000_000_000L
private val material = SetupPairingMaterial(session, approvedOrigin, apkSHA,
    requireNotNull(approvedPolicy.profile("grpc.example.test:9443", "grpc.example.test", "")),
    "setup-synthetic", "k".repeat(43), "v".repeat(43), "i".repeat(43), "f".repeat(43))
// short_registration_code for the Windows device ID derived in enrollment_manager_test.cc.
private const val nativeDeviceCode = "R8EW-263L"
private val invalidDeviceCodes = listOf("123456", "234567", "R8E-263L", "R8EW-263LA", "R8EW263L", "r8ew-263l",
    "R8EW–263L", " R8EW-263L", "R8EW-263L\n", "Ｒ8EW-263L", "R8EW-263I", "R8EW-263O", "R8EW-2630", "R8EW-2631")

class SetupPairingStateTest {
    @Test fun stageAcknowledgementsAreOrderedAndBoundDeadlineIsMonotonic() {
        val pending = initialSetupPending(material, enrolledAt)
        assertEquals(SetupStep.VERIFY, pending.step)
        assertEquals(3, setOf(pending.verifyEvent, pending.installEvent, pending.failedEvent).size)
        assertNull(setupReportAdvanced(pending, SetupReportStage.INSTALL, pending.deadline, enrolledAt))
        assertNull(activeSetupIdentity(pending, "android-test", "t".repeat(64), enrolledAt))
        val verifyExpiry = enrolledAt + 30_000
        val verified = requireNotNull(setupReportAdvanced(pending, SetupReportStage.VERIFY, verifyExpiry, enrolledAt))
        assertEquals(SetupStep.INSTALL, verified.step)
        assertEquals(verifyExpiry, verified.deadline)
        assertEquals(pending.verifyEvent, verified.verifyEvent)
        assertEquals(pending.installEvent, verified.installEvent)
        assertFalse(setupStateMatches(verified, pending))
        val installed = requireNotNull(setupReportAdvanced(verified, SetupReportStage.INSTALL, pending.deadline, enrolledAt + 1))
        assertEquals(verifyExpiry, installed.deadline)
        assertEquals(SetupStep.ENROLL, installed.step)
        assertNull(activeSetupIdentity(installed, "android-test", "t".repeat(64), verifyExpiry))
        assertNull(activeSetupIdentity(installed, "android-test", "bad", enrolledAt))
        val active = requireNotNull(activeSetupIdentity(installed, "android-test", "t".repeat(64), enrolledAt))
        assertEquals(pending.revision, active.revision)
        assertFalse(setupStateMatches(active, installed))
    }

    @Test fun restartReusesTheSameReportIdsAndRejectsProfileOrRevisionDrift() {
        val pending = initialSetupPending(material, enrolledAt)
        val bytes = SetupPairingStateCodec.encode(pending)
        val restored = SetupPairingStateCodec.decode(bytes, approvedPolicy) as SetupPairingState.Pending
        assertEquals(pending.revision, restored.revision)
        assertEquals(pending.verifyEvent, restored.verifyEvent)
        assertEquals(pending.installEvent, restored.installEvent)
        assertTrue(setupStateMatches(restored, pending))
        assertFalse(setupStateMatches(restored, initialSetupPending(material, enrolledAt)))
        assertFalse(mayBeginSetupPairing(restored))
        assertFalse(mayBeginSetupPairing(SetupPairingState.Unavailable))
        val wrong = JSONObject(bytes.toString(Charsets.UTF_8)).put("port", 9090).toString().toByteArray()
        assertThrows(IllegalArgumentException::class.java) { SetupPairingStateCodec.decode(wrong, approvedPolicy) }
    }

    @Test fun nativePendingPersistsTheApprovalCodeWithoutADeviceToken() {
        val pending = initialSetupPending(material, enrolledAt).copy(step = SetupStep.ENROLL)
        val awaitingApproval = requireNotNull(pendingSetupApproval(pending, nativeDeviceCode, ""))
        assertEquals(pending.revision, awaitingApproval.revision)
        assertEquals(SetupStep.ENROLL, awaitingApproval.step)
        assertEquals(nativeDeviceCode, awaitingApproval.shortCode)
        assertSame(awaitingApproval, pendingSetupApproval(awaitingApproval, nativeDeviceCode, ""))
        assertNotNull(pendingSetupApproval(pending, "UZ89-WY2L", ""))
        val restored = SetupPairingStateCodec.decode(SetupPairingStateCodec.encode(awaitingApproval), approvedPolicy)
            as SetupPairingState.Pending
        assertEquals(nativeDeviceCode, restored.shortCode)
        assertEquals(pending.revision, restored.revision)
    }

    @Test fun nativePendingRejectsMalformedCodesAndUnexpectedDeviceTokens() {
        val pending = initialSetupPending(material, enrolledAt).copy(step = SetupStep.ENROLL)
        assertNull(pendingSetupApproval(pending, nativeDeviceCode, "t".repeat(64)))
        assertNull(pendingSetupApproval(pending.copy(step = SetupStep.INSTALL), nativeDeviceCode, ""))
        for (code in invalidDeviceCodes + "") {
            assertNull("unexpected approval code $code", pendingSetupApproval(pending, code, ""))
        }
    }

    @Test fun codecRejectsInvalidPendingApprovalCodesWhileAllowingAnUnassignedCode() {
        val pending = initialSetupPending(material, enrolledAt).copy(step = SetupStep.ENROLL)
        val bytes = SetupPairingStateCodec.encode(pending)
        val restored = SetupPairingStateCodec.decode(bytes, approvedPolicy) as SetupPairingState.Pending
        assertEquals("", restored.shortCode)
        for (code in invalidDeviceCodes) {
            val wrong = JSONObject(bytes.toString(Charsets.UTF_8)).put("short_code", code).toString().toByteArray()
            assertThrows(IllegalArgumentException::class.java) { SetupPairingStateCodec.decode(wrong, approvedPolicy) }
        }
        val withToken = JSONObject(bytes.toString(Charsets.UTF_8)).put("token", "t".repeat(64))
        assertThrows(IllegalArgumentException::class.java) {
            SetupPairingStateCodec.decode(withToken.toString().toByteArray(), approvedPolicy)
        }
        val early = pending.copy(step = SetupStep.INSTALL, shortCode = nativeDeviceCode)
        assertThrows(IllegalArgumentException::class.java) {
            SetupPairingStateCodec.decode(SetupPairingStateCodec.encode(early), approvedPolicy)
        }
    }

    @Test fun activatingOrRevokingReplacesTemporaryOrActiveMaterial() {
        val pending = initialSetupPending(material, enrolledAt).copy(step = SetupStep.ENROLL)
        val active = requireNotNull(activeSetupIdentity(pending, "android-synthetic", "a".repeat(64), enrolledAt))
        val bytes = SetupPairingStateCodec.encode(active)
        val wire = JSONObject(bytes.toString(Charsets.UTF_8))
        for (key in listOf("installer_key", "installer_id", "verify_ticket", "install_ticket", "failed_ticket", "short_code", "session")) {
            assertFalse("temporary material must not survive activation", wire.has(key))
        }
        assertFalse(mayBeginSetupPairing(active))
        val closed = SetupPairingState.Closed(active.revision, SetupClosed.REVOKED)
        val closedBody = JSONObject(SetupPairingStateCodec.encode(closed).toString(Charsets.UTF_8))
        assertFalse(closedBody.has("token"))
        assertFalse(closedBody.has("device"))
        assertTrue(mayBeginSetupPairing(closed))
        assertFalse(setupStateMatches(closed, active))
    }
}
