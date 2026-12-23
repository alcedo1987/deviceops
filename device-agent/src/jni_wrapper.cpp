// ============================================================
// jni_wrapper.cpp - JNI 包装层
// ============================================================
// ============================================================
// Kotlin companion object 方法（@JvmStatic）→ Java: DeviceAgentService.nativeStart()
// C++ JNI: (JNIEnv*, jclass, ...) = static method
//
// 调用顺序：
//   1. System.loadLibrary("device-agent") → JNI_OnLoad
//   2. onCreate() → nativeStart(serverHost, serverPort)  ← companion object @JvmStatic
//   3. onDestroy() → nativeStop()
// ============================================================

#include <jni.h>
#include <algorithm>
#include <exception>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <memory>
#include <mutex>
#include <android/log.h>
#include "client/device_client.h"
#include "enrollment/enrollment_manager.h"
#include "client/command_handler.h"
#include "client/network_info.h"
#include "config/config.h"
#include "config/p2p_config_store.h"
#include "logger/logger.h"
#include "executor/executor.h"
#include "download/idownload_manager.h"
#include "download/android_download_manager.h"
#include "download/network_policy.h"
#include "download/p2p_download_manager.h"
#include "jni_bridge.h"
#include "observability/android_observability_bridge.h"
#include "observability/mole_platform.h"
#ifdef DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE
#include "remotedesktop/platform/android/android_remote_assistance.h"
#endif
#ifdef DEVICE_AGENT_LAB_RECOVERY
#include "tasks/lab_recovery_agent.h"
#endif

#define LOG_TAG "DeviceAgentJNI"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ─── 前向声明 ─────────────────────────────────────────

// JNI native 方法实现
static jint native_start_legacy(JNIEnv*, jclass, jobject, jstring, jint, jstring);
static jint Java_com_deviceagent_DeviceAgentService_nativeStart_impl(JNIEnv* env, jclass clazz, jobject serviceObj, jstring jServerHost, jint jServerPort, jstring jDeviceId, jstring jToken, jstring jRecoveryRoot, jstring jRevision);
static jobjectArray native_enroll(JNIEnv*, jclass, jstring, jint, jstring, jstring, jstring);
static jobjectArray native_enroll_tls(JNIEnv*, jclass, jstring, jint, jstring, jstring, jstring, jstring, jstring);
static jint native_start_enrolled_tls(JNIEnv*, jclass, jobject, jstring, jint, jstring, jstring, jstring, jstring, jstring);
static jboolean native_authorization_lost(JNIEnv*, jclass);
static jboolean native_terminal_file_upload_cancelled(JNIEnv*, jclass, jlong);
static void Java_com_deviceagent_DeviceAgentService_nativeStop_impl(JNIEnv* env, jclass clazz);
static jboolean Java_com_deviceagent_DeviceAgentService_nativeReportReleaseStatus_impl(
    JNIEnv* env,
    jclass clazz,
    jstring jBatchId,
    jstring jFileId,
    jstring jStatus,
    jlong jDownloadedBytes,
    jstring jErrorCode,
    jstring jErrorMessage,
    jint jCompletionPath,
    jlong jPeerBytes,
    jlong jWebSeedBytes);
static void Java_com_deviceagent_DeviceAgentService_nativeOnNetworkChanged_impl(JNIEnv* env, jclass clazz, jboolean isCellular, jboolean isWifi);

// ─── 全局变量（跨函数共享）────────────────────────────
// g_jvm / g_java_service 在 jni_bridge.h 声明为 extern（由 android_executor.cc 定义）
// g_client / g_client_mutex 仅在此文件使用
static std::shared_ptr<device_agent::DeviceClient> g_client;
static std::shared_ptr<device_agent::Executor> g_executor;
static std::shared_ptr<device_agent::NetworkPolicy> g_network_policy;
static std::shared_ptr<device_agent::P2PConfigStore> g_p2p_config_store;
static std::unique_ptr<device_agent::CommandHandler> g_handler;
static std::mutex g_lifecycle_mutex;
static std::mutex g_client_mutex;
static std::mutex g_java_service_mutex;
static std::mutex g_terminal_upload_mutex;
static std::map<jlong, device_agent::terminal_files::UploadCancelled> g_terminal_upload_leases;
static jlong g_terminal_upload_serial = 0;
#ifdef DEVICE_AGENT_LAB_RECOVERY
static std::atomic<bool> g_recovery_running{false};
static std::thread g_recovery_thread;
#endif

static terminal_agent::v1::ReleaseDeviceStatus parseReleaseDeviceStatus(std::string_view status) {
    if (status == "pending") return terminal_agent::v1::RELEASE_DEVICE_STATUS_PENDING;
    if (status == "ready") return terminal_agent::v1::RELEASE_DEVICE_STATUS_READY;
    if (status == "downloading") return terminal_agent::v1::RELEASE_DEVICE_STATUS_DOWNLOADING;
    if (status == "downloaded") return terminal_agent::v1::RELEASE_DEVICE_STATUS_DOWNLOADED;
    if (status == "installing") return terminal_agent::v1::RELEASE_DEVICE_STATUS_INSTALLING;
    if (status == "installed") return terminal_agent::v1::RELEASE_DEVICE_STATUS_INSTALLED;
    if (status == "download_failed") return terminal_agent::v1::RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED;
    if (status == "install_failed") return terminal_agent::v1::RELEASE_DEVICE_STATUS_INSTALL_FAILED;
    if (status == "cancelled") return terminal_agent::v1::RELEASE_DEVICE_STATUS_CANCELLED;
    if (status == "retrying") return terminal_agent::v1::RELEASE_DEVICE_STATUS_RETRYING;
    return terminal_agent::v1::RELEASE_DEVICE_STATUS_UNSPECIFIED;
}

static terminal_agent::v1::ReleaseErrorCode parseReleaseErrorCode(std::string_view code) {
    if (code == "NETWORK_ERROR") return terminal_agent::v1::RELEASE_ERROR_CODE_NETWORK_ERROR;
    if (code == "SERVER_ERROR") return terminal_agent::v1::RELEASE_ERROR_CODE_SERVER_ERROR;
    if (code == "STORAGE_ERROR") return terminal_agent::v1::RELEASE_ERROR_CODE_STORAGE_ERROR;
    if (code == "CHECKSUM_FAILED") return terminal_agent::v1::RELEASE_ERROR_CODE_CHECKSUM_FAILED;
    if (code == "INSTALL_ERROR") return terminal_agent::v1::RELEASE_ERROR_CODE_INSTALL_ERROR;
    if (code == "BUSINESS_ERROR") return terminal_agent::v1::RELEASE_ERROR_CODE_BUSINESS_ERROR;
    return terminal_agent::v1::RELEASE_ERROR_CODE_UNSPECIFIED;
}

static terminal_agent::v1::CompletionPath parseCompletionPath(jint path) {
    switch (path) {
        case 1:
            return terminal_agent::v1::P2P_PRIMARY;
        case 2:
            return terminal_agent::v1::WEB_SEED_PRIMARY;
        case 3:
            return terminal_agent::v1::HTTP_FALLBACK_STALL;
        case 4:
            return terminal_agent::v1::HTTP_FALLBACK_SHA_MISMATCH;
        default:
            return terminal_agent::v1::COMPLETION_PATH_UNSPECIFIED;
    }
}

// ─── JNI_OnLoad（库加载时保存 JVM + 注册所有 native 方法）──

// JNI 方法表（用于 RegisterNatives）
// 注意：只有 Kotlin "external fun" 声明的方法才能注册到 RegisterNatives。
// onUpgradeApp / onDownloadReady 等是普通 Kotlin 方法，C++ 通过 CallVoidMethod 回调，
// 不需要也不应该放在这里。
static JNINativeMethod g_methods[] = {
    {
        const_cast<char*>("nativeStart"),
        const_cast<char*>("(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/String;)I"),
        reinterpret_cast<void*>(&native_start_legacy)
    },
    {
        const_cast<char*>("nativeStartEnrolled"),
        const_cast<char*>("(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I"),
        reinterpret_cast<void*>(&Java_com_deviceagent_DeviceAgentService_nativeStart_impl)
    },
    {
        const_cast<char*>("nativeEnroll"),
        const_cast<char*>("(Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)[Ljava/lang/String;"),
        reinterpret_cast<void*>(&native_enroll)
    },
    {
        const_cast<char*>("nativeEnrollTLS"),
        const_cast<char*>("(Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[Ljava/lang/String;"),
        reinterpret_cast<void*>(&native_enroll_tls)
    },
    {
        const_cast<char*>("nativeStartEnrolledTLS"),
        const_cast<char*>("(Ljava/lang/Object;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I"),
        reinterpret_cast<void*>(&native_start_enrolled_tls)
    },
    {
        const_cast<char*>("nativeAuthorizationLost"),
        const_cast<char*>("()Z"),
        reinterpret_cast<void*>(&native_authorization_lost)
    },
    {
        const_cast<char*>("nativeTerminalFileUploadCancelled"),
        const_cast<char*>("(J)Z"),
        reinterpret_cast<void*>(&native_terminal_file_upload_cancelled)
    },
    {
        const_cast<char*>("nativeStop"),
        const_cast<char*>("()V"),
        reinterpret_cast<void*>(&Java_com_deviceagent_DeviceAgentService_nativeStop_impl)
    },
    {
        const_cast<char*>("nativeReportReleaseStatus"),
        const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;Ljava/lang/String;IJJ)Z"),
        reinterpret_cast<void*>(&Java_com_deviceagent_DeviceAgentService_nativeReportReleaseStatus_impl)
    },
    {
        const_cast<char*>("nativeOnNetworkChanged"),
        const_cast<char*>("(ZZ)V"),
        reinterpret_cast<void*>(&Java_com_deviceagent_DeviceAgentService_nativeOnNetworkChanged_impl)
    }
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    g_jvm = vm;

    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("JNI_OnLoad: GetEnv failed");
        return JNI_ERR;
    }

    // 查找 DeviceAgentService 类
    jclass cls = env->FindClass("com/deviceagent/DeviceAgentService");
    if (cls == nullptr) {
        LOGE("JNI_OnLoad: FindClass failed");
        return JNI_ERR;
    }

    // 硬编码注册，跳过 JNI 名称查找
    const jint method_count = sizeof(g_methods) / sizeof(g_methods[0]);
    if (env->RegisterNatives(cls, g_methods, method_count) != 0) {
        LOGE("JNI_OnLoad: RegisterNatives failed");
        return JNI_ERR;
    }

    LOGI("JNI_OnLoad: JVM initialized, registered %d native methods", method_count);
    return JNI_VERSION_1_6;
}

// ─── Toast 回调 ─────────────────────────────────────────

static void android_show_toast(const std::string& msg) {
    JNIEnv* env = getJNIEnv();
    if (env == nullptr || g_java_service == nullptr) {
        LOGI("Toast (no service): %s", msg.c_str());
        return;
    }
    jclass clazz = env->GetObjectClass(g_java_service);
    if (clazz == nullptr) {
        LOGE("Toast: service class not found");
        return;
    }
    jmethodID showToast = env->GetMethodID(clazz, "showToast", "(Ljava/lang/String;)V");
    if (showToast == nullptr) {
        LOGE("Toast: showToast method not found");
        return;
    }
    jstring jmsg = env->NewStringUTF(msg.c_str());
    env->CallVoidMethod(g_java_service, showToast, jmsg);
    env->DeleteLocalRef(jmsg);
}

// ─── 命令执行回调 ─────────────────────────────────────────

static bool report_command_resultJNI(const terminal_agent::v1::CommandResult& result) {
    JNIEnv* env = getJNIEnv();
    if (env == nullptr || g_java_service == nullptr) return false;
    jclass clazz = env->GetObjectClass(g_java_service);
    if (clazz == nullptr) return false;
    jmethodID method = env->GetMethodID(clazz, "onCommandResult", "(Ljava/lang/String;Ljava/lang/String;)V");
    if (method == nullptr) return false;
    jstring jCmdId = env->NewStringUTF(result.command_id().c_str());
    jstring jStatus = env->NewStringUTF(result.status().c_str());
    env->CallVoidMethod(g_java_service, method, jCmdId, jStatus);
    env->DeleteLocalRef(jCmdId);
    env->DeleteLocalRef(jStatus);
    return true;
}

class ScopedJniEnv {
public:
    ScopedJniEnv() = default;
    ~ScopedJniEnv() {
        if (attached_ && g_jvm != nullptr) {
            g_jvm->DetachCurrentThread();
        }
    }

    ScopedJniEnv(const ScopedJniEnv&) = delete;
    ScopedJniEnv& operator=(const ScopedJniEnv&) = delete;
    ScopedJniEnv(ScopedJniEnv&& other) noexcept
        : env_(other.env_), attached_(other.attached_) {
        other.env_ = nullptr;
        other.attached_ = false;
    }
    ScopedJniEnv& operator=(ScopedJniEnv&&) = delete;

    JNIEnv* get() const { return env_; }

    static ScopedJniEnv current() {
        ScopedJniEnv scoped;
        if (g_jvm == nullptr) {
            return scoped;
        }
        jint status = g_jvm->GetEnv(reinterpret_cast<void**>(&scoped.env_), JNI_VERSION_1_6);
        if (status == JNI_EDETACHED) {
            if (g_jvm->AttachCurrentThread(&scoped.env_, nullptr) == JNI_OK) {
                scoped.attached_ = true;
            } else {
                scoped.env_ = nullptr;
            }
        } else if (status != JNI_OK) {
            scoped.env_ = nullptr;
        }
        return scoped;
    }

private:
    JNIEnv* env_ = nullptr;
    bool attached_ = false;
};

static jclass get_service_class(JNIEnv* env) {
    if (env == nullptr || g_java_service == nullptr) {
        return nullptr;
    }
    return env->GetObjectClass(g_java_service);
}

static void clear_jni_exception(JNIEnv* env, const char* label) {
    if (env != nullptr && env->ExceptionCheck()) {
        LOGE("%s: Java exception", label);
        env->ExceptionDescribe();
        env->ExceptionClear();
    }
}

static std::string jstring_to_std(JNIEnv* env, jstring value) {
    if (env == nullptr || value == nullptr) {
        return "";
    }
    const char* raw = env->GetStringUTFChars(value, nullptr);
    if (raw == nullptr) {
        return "";
    }
    std::string out(raw);
    env->ReleaseStringUTFChars(value, raw);
    return out;
}

static jobject snapshot_java_service(JNIEnv* env) {
    if (env == nullptr) return nullptr;
    std::lock_guard<std::mutex> lock(g_java_service_mutex);
    return g_java_service == nullptr ? nullptr : env->NewLocalRef(g_java_service);
}

static jboolean native_terminal_file_upload_cancelled(JNIEnv*, jclass, jlong lease) {
    std::lock_guard<std::mutex> lock(g_terminal_upload_mutex);
    const auto found = g_terminal_upload_leases.find(lease);
    return found == g_terminal_upload_leases.end() || found->second() ? JNI_TRUE : JNI_FALSE;
}

static device_agent::TerminalFileConfig android_terminal_file_configuration(JNIEnv* env, jobject service) {
    if (!service || env->PushLocalFrame(12) != JNI_OK) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return {};
    }
    device_agent::TerminalFileConfig result;
    const auto clazz = env->GetObjectClass(service);
    const auto method = clazz ? env->GetMethodID(clazz, "terminalFileConfiguration", "()[Ljava/lang/String;") : nullptr;
    const auto rows = method ? static_cast<jobjectArray>(env->CallObjectMethod(service, method)) : nullptr;
    if (!env->ExceptionCheck() && rows && env->GetArrayLength(rows) == 8) {
        std::vector<std::string> values;
        for (jsize i = 0; i < 8 && !env->ExceptionCheck(); ++i) {
            const auto row = static_cast<jstring>(env->GetObjectArrayElement(rows, i));
            if (!row || env->ExceptionCheck() || env->GetStringUTFLength(row) > 4096) break;
            values.push_back(jstring_to_std(env, row));
        }
        if (values.size() == 8 && !env->ExceptionCheck()) {
            result.enabled = true;
            result.grpc_authority = std::move(values[0]);
            result.grpc_ca_file = std::move(values[1]);
            result.grpc_certificate_file = std::move(values[2]);
            result.grpc_key_file = std::move(values[3]);
            result.upload_origin = std::move(values[4]);
            result.spool_directory = std::move(values[5]);
            result.allowed_roots = {std::move(values[6]), std::move(values[7])};
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return result;
}

static device_agent::TerminalConfigTransport android_terminal_config_configuration(JNIEnv* env, jobject service) {
    if (!service || env->PushLocalFrame(12) != JNI_OK) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return {};
    }
    device_agent::TerminalConfigTransport result;
    const auto clazz = env->GetObjectClass(service);
    const auto method = clazz ? env->GetMethodID(clazz, "terminalConfigConfiguration", "()[[B") : nullptr;
    const auto rows = method ? static_cast<jobjectArray>(env->CallObjectMethod(service, method)) : nullptr;
    if (!env->ExceptionCheck() && rows && env->GetArrayLength(rows) == 7) {
        std::string* fields[] = {&result.grpc_authority, &result.grpc_ca_file, &result.grpc_certificate_file,
            &result.grpc_key_file, &result.runtime_directory, &result.backup_directory, &result.profiles};
        result.enabled = true;
        for (jsize i = 0; i < 7; ++i) {
            const auto row = static_cast<jbyteArray>(env->GetObjectArrayElement(rows, i));
            const auto size = row ? env->GetArrayLength(row) : -1;
            if (env->ExceptionCheck() || size < 0 || size > (i == 6 ? 64 * 4096 : 4096)) {
                result.enabled = false;
                break;
            }
            fields[i]->resize(static_cast<std::size_t>(size));
            if (size) env->GetByteArrayRegion(row, 0, size, reinterpret_cast<jbyte*>(fields[i]->data()));
            if (env->ExceptionCheck() || fields[i]->find('\0') != std::string::npos) {
                result.enabled = false;
                break;
            }
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return result.enabled ? std::move(result) : device_agent::TerminalConfigTransport{};
}

static bool android_terminal_config_reload(std::string_view id, bool execute) {
    auto scoped = ScopedJniEnv::current();
    auto* env = scoped.get();
    if (!env || env->PushLocalFrame(4) != JNI_OK) return false;
    const auto service = snapshot_java_service(env);
    const auto clazz = service ? env->GetObjectClass(service) : nullptr;
    const auto method = clazz ? env->GetMethodID(clazz, "reloadTerminalConfigService", "(Ljava/lang/String;Z)Z") : nullptr;
    const std::string name(id);
    const auto key = method ? env->NewStringUTF(name.c_str()) : nullptr;
    const bool acknowledged = key && env->CallBooleanMethod(service, method, key,
        static_cast<jboolean>(execute ? JNI_TRUE : JNI_FALSE)) == JNI_TRUE;
    const bool exception = env->ExceptionCheck();
    if (exception) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return acknowledged && !exception;
}

static device_agent::terminal_files::UploadResponse android_terminal_file_upload(
    const std::string& destination, const device_agent::terminal_files::UploadRequest& input,
    const device_agent::terminal_files::UploadCancelled& cancelled) {
    namespace files = device_agent::terminal_files;
    if (!cancelled || cancelled() || input.native_handle < 0 ||
        input.native_handle > std::numeric_limits<jint>::max()) return {};
    auto scoped = ScopedJniEnv::current();
    auto* env = scoped.get();
    if (!env || env->PushLocalFrame(10) != JNI_OK) {
        if (env && env->ExceptionCheck()) env->ExceptionClear();
        return {};
    }
    jlong lease = 0;
    {
        std::lock_guard<std::mutex> lock(g_terminal_upload_mutex);
        if (g_terminal_upload_serial < std::numeric_limits<jlong>::max()) {
            lease = ++g_terminal_upload_serial;
            g_terminal_upload_leases.emplace(lease, cancelled);
        }
    }
    const auto service = lease ? snapshot_java_service(env) : nullptr;
    const auto clazz = service ? env->GetObjectClass(service) : nullptr;
    const auto method = clazz ? env->GetMethodID(clazz, "uploadTerminalFile",
        "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JJJ)Ljava/lang/String;") : nullptr;
    const auto url = method ? env->NewStringUTF(destination.c_str()) : nullptr;
    const auto pull = url ? env->NewStringUTF(input.pull_id.c_str()) : nullptr;
    const auto grant = pull ? env->NewStringUTF(input.grant.credential.c_str()) : nullptr;
    const auto digest = grant ? env->NewStringUTF(files::TerminalFileDigestHex(input.sha256).c_str()) : nullptr;
    const auto result = digest ? static_cast<jstring>(env->CallObjectMethod(service, method,
        static_cast<jint>(input.native_handle), url, pull, grant, digest, static_cast<jlong>(input.size),
        static_cast<jlong>(std::min(input.deadline_unix_ms, input.grant.expires_unix_ms)), lease)) : nullptr;
    files::UploadResponse response;
    if (!env->ExceptionCheck() && result && env->GetStringUTFLength(result) <= files::kUploadResponseMaxBytes) {
        auto body = jstring_to_std(env, result);
        if (!env->ExceptionCheck()) response = {201, input.size, std::move(body)};
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    {
        std::lock_guard<std::mutex> lock(g_terminal_upload_mutex);
        g_terminal_upload_leases.erase(lease);
    }
    return response;
}

static void persist_android_revocation(const std::string& revision, bool tls) {
    auto scoped = ScopedJniEnv::current();
    auto* env = scoped.get();
    if (!env || env->PushLocalFrame(4) != JNI_OK) return;
    const auto service = snapshot_java_service(env);
    const auto clazz = service ? env->GetObjectClass(service) : nullptr;
    const auto method = clazz ? env->GetMethodID(clazz,
        tls ? "onSetupEnrollmentCredentialRejected" : "onEnrollmentCredentialRejected",
        "(Ljava/lang/String;)V") : nullptr;
    const auto generation = method ? env->NewStringUTF(revision.c_str()) : nullptr;
    if (generation) env->CallVoidMethod(service, method, generation);
    if (tls) {
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            LOGE("TLS enrollment revocation callback failed");
        }
    } else {
        clear_jni_exception(env, "persist_android_revocation");
    }
    env->PopLocalFrame(nullptr);
}

#ifdef DEVICE_AGENT_LAB_RECOVERY
static bool start_protected_demo(const std::string& operation, const std::string& claim) {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    auto* env = scoped.get();
    if (!env || env->PushLocalFrame(4) != JNI_OK) return false;
    const auto service = snapshot_java_service(env);
    const auto clazz = service ? env->GetObjectClass(service) : nullptr;
    const auto method = clazz ? env->GetMethodID(clazz, "startProtectedRecoveryDemo",
        "(Ljava/lang/String;Ljava/lang/String;)Z") : nullptr;
    const auto op = method ? env->NewStringUTF(operation.c_str()) : nullptr;
    const auto id = op ? env->NewStringUTF(claim.c_str()) : nullptr;
    const bool ready = id && env->CallBooleanMethod(service, method, op, id) == JNI_TRUE;
    const bool exception = env->ExceptionCheck();
    clear_jni_exception(env, "startProtectedRecoveryDemo");
    env->PopLocalFrame(nullptr);
    return ready && !exception;
}
#endif

static std::optional<device_agent::observability::AndroidSnapshotArray>
collect_android_observability_array() {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    JNIEnv* env = scoped.get();
    jobject service = snapshot_java_service(env);
    if (service == nullptr) {
        clear_jni_exception(env, "collectObservabilitySnapshot.NewLocalRef");
        return std::nullopt;
    }
    jclass clazz = env->GetObjectClass(service);
    if (clazz == nullptr) {
        clear_jni_exception(env, "collectObservabilitySnapshot.GetObjectClass");
        env->DeleteLocalRef(service);
        return std::nullopt;
    }
    jmethodID method = env->GetMethodID(clazz, "collectObservabilitySnapshot", "()[Ljava/lang/String;");
    if (method == nullptr) {
        clear_jni_exception(env, "collectObservabilitySnapshot.GetMethodID");
        env->DeleteLocalRef(clazz);
        env->DeleteLocalRef(service);
        return std::nullopt;
    }
    auto array = static_cast<jobjectArray>(env->CallObjectMethod(service, method));
    if (env->ExceptionCheck() || array == nullptr) {
        clear_jni_exception(env, "collectObservabilitySnapshot.CallObjectMethod");
        env->DeleteLocalRef(clazz);
        env->DeleteLocalRef(service);
        return std::nullopt;
    }
    device_agent::observability::AndroidSnapshotArray fields;
    const jsize length = env->GetArrayLength(array);
    fields.reserve(static_cast<std::size_t>(length));
    for (jsize index = 0; index < length; ++index) {
        jstring item = static_cast<jstring>(env->GetObjectArrayElement(array, index));
        if (env->ExceptionCheck()) {
            clear_jni_exception(env, "collectObservabilitySnapshot.GetObjectArrayElement");
            env->DeleteLocalRef(array);
            env->DeleteLocalRef(clazz);
            env->DeleteLocalRef(service);
            return std::nullopt;
        }
        if (item == nullptr) {
            fields.emplace_back(std::nullopt);
        } else {
            std::string converted = jstring_to_std(env, item);
            if (env->ExceptionCheck()) {
                clear_jni_exception(env, "collectObservabilitySnapshot.GetStringUTFChars");
                env->DeleteLocalRef(item);
                env->DeleteLocalRef(array);
                env->DeleteLocalRef(clazz);
                env->DeleteLocalRef(service);
                return std::nullopt;
            }
            fields.emplace_back(std::move(converted));
            env->DeleteLocalRef(item);
        }
    }
    env->DeleteLocalRef(array);
    env->DeleteLocalRef(clazz);
    env->DeleteLocalRef(service);
    return fields;
}

static bool android_mole_enabled(JNIEnv* env, jobject service) {
    const auto clazz = env->GetObjectClass(service);
    const auto method = clazz ? env->GetMethodID(clazz, "moleTelemetryLocallyEnabled", "()Z") : nullptr;
    const auto result = method ? env->CallBooleanMethod(service, method) : JNI_FALSE;
    const bool failed = env->ExceptionCheck();
    if (failed) env->ExceptionClear();
    if (clazz) env->DeleteLocalRef(clazz);
    return !failed && result == JNI_TRUE;
}

template <typename Fields>
static Fields collect_android_mole_fields(const char* name) {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    JNIEnv* env = scoped.get();
    const auto service = snapshot_java_service(env);
    if (!service) {
        if (env && env->ExceptionCheck()) env->ExceptionClear();
        return {};
    }
    const auto clazz = env->GetObjectClass(service);
    const auto method = clazz ? env->GetMethodID(clazz, name, "()[I") : nullptr;
    const auto array = method ? static_cast<jintArray>(env->CallObjectMethod(service, method)) : nullptr;
    Fields fields{};
    if (!env->ExceptionCheck() && array && env->GetArrayLength(array) == static_cast<jsize>(fields.size())) {
        env->GetIntArrayRegion(array, 0, static_cast<jsize>(fields.size()), fields.data());
    }
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        fields.fill(0);
    }
    if (array) env->DeleteLocalRef(array);
    if (clazz) env->DeleteLocalRef(clazz);
    env->DeleteLocalRef(service);
    return fields;
}

static void call_p2p_started(const device_agent::DownloadRequest& req, const std::string& localPath) {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    JNIEnv* env = scoped.get();
    jclass clazz = get_service_class(env);
    if (clazz == nullptr) {
        LOGE("P2P callback: service unavailable for onP2PStarted");
        return;
    }

    jmethodID method = env->GetMethodID(
        clazz,
        "onP2PStarted",
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
    if (method == nullptr) {
        clear_jni_exception(env, "onP2PStarted");
        env->DeleteLocalRef(clazz);
        return;
    }

    jstring jBatch = env->NewStringUTF(req.batch_id.c_str());
    jstring jFile = env->NewStringUTF(req.file_id.c_str());
    jstring jCmd = env->NewStringUTF(req.command_id.c_str());
    jstring jSha = env->NewStringUTF(req.expected_sha256.c_str());
    jstring jPath = env->NewStringUTF(localPath.c_str());
    jstring jType = env->NewStringUTF(req.file_type.c_str());
    jstring jUrl = env->NewStringUTF(req.url.c_str());
    env->CallVoidMethod(g_java_service, method, jBatch, jFile, jCmd, jSha, jPath, jType, jUrl);
    clear_jni_exception(env, "onP2PStarted");
    env->DeleteLocalRef(jBatch);
    env->DeleteLocalRef(jFile);
    env->DeleteLocalRef(jCmd);
    env->DeleteLocalRef(jSha);
    env->DeleteLocalRef(jPath);
    env->DeleteLocalRef(jType);
    env->DeleteLocalRef(jUrl);
    env->DeleteLocalRef(clazz);
}

static void call_p2p_progress(const device_agent::DownloadProgress& progress) {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    JNIEnv* env = scoped.get();
    jclass clazz = get_service_class(env);
    if (clazz == nullptr) {
        LOGE("P2P callback: service unavailable for onP2PProgress");
        return;
    }

    jmethodID method = env->GetMethodID(clazz, "onP2PProgress", "(IJJ)V");
    if (method == nullptr) {
        clear_jni_exception(env, "onP2PProgress");
        env->DeleteLocalRef(clazz);
        return;
    }

    env->CallVoidMethod(
        g_java_service,
        method,
        static_cast<jint>(progress.percent),
        static_cast<jlong>(progress.downloaded_bytes),
        static_cast<jlong>(progress.total_bytes));
    clear_jni_exception(env, "onP2PProgress");
    env->DeleteLocalRef(clazz);
}

static void call_p2p_complete(bool success,
                              const std::string& error,
                              device_agent::CompletionPathTelemetry completion_path,
                              int64_t peer_bytes,
                              int64_t web_seed_bytes) {
    ScopedJniEnv scoped = ScopedJniEnv::current();
    JNIEnv* env = scoped.get();
    jclass clazz = get_service_class(env);
    if (clazz == nullptr) {
        LOGE("P2P callback: service unavailable for onP2PComplete");
        return;
    }

    jmethodID method = env->GetMethodID(clazz, "onP2PComplete", "(ZLjava/lang/String;IJJ)V");
    if (method == nullptr) {
        clear_jni_exception(env, "onP2PComplete");
        env->DeleteLocalRef(clazz);
        return;
    }

    jstring jError = env->NewStringUTF(error.c_str());
    env->CallVoidMethod(
        g_java_service,
        method,
        success ? JNI_TRUE : JNI_FALSE,
        jError,
        static_cast<jint>(completion_path),
        static_cast<jlong>(peer_bytes),
        static_cast<jlong>(web_seed_bytes));
    clear_jni_exception(env, "onP2PComplete");
    env->DeleteLocalRef(jError);
    env->DeleteLocalRef(clazz);
}

static jobjectArray android_enroll(JNIEnv* env, jstring host, jint port,
                                   jstring key_id, jstring key, jstring android_id,
                                   bool tls, jstring ca_file, jstring tls_server_name) {
    device_agent::Config cfg{};
    cfg.server.host = jstring_to_std(env, host);
    cfg.server.port = port;
    cfg.server.use_tls = tls;
    cfg.server.ca_file = jstring_to_std(env, ca_file);
    cfg.server.tls_server_name = jstring_to_std(env, tls_server_name);
    cfg.enrollment.installer_key_id = jstring_to_std(env, key_id);
    cfg.enrollment.installer_key = jstring_to_std(env, key);
    cfg.enrollment.timeout_seconds = 4;
    const auto id = jstring_to_std(env, android_id);
    device_agent::enrollment::EnrollOnceResult result;
    try {
        result = device_agent::enrollment::enroll_configured_device_once(
            cfg, id.empty() ? "" : "android_id=" + id);
    } catch (const std::exception&) {
        result.status = "error";
    }
    if (tls) {
        if (result.retryable && result.status != "pending") {
            result.status = "retry";
        } else if (result.status != "active" && result.status != "pending" &&
                   result.status != "rejected" && result.status != "revoked") {
            result.status = "error";
        }
    }
    const auto& device = result.credential.device_id;
    const auto code = device.empty() ? "" : device_agent::enrollment::short_registration_code(device);
    const std::string fields[] = {result.status, device, code, result.active ? result.credential.token : "",
                                  std::to_string(result.retry_after_seconds)};
    jclass string_class = env->FindClass("java/lang/String");
    if (string_class == nullptr) return nullptr;
    jobjectArray output = env->NewObjectArray(5, string_class, nullptr);
    env->DeleteLocalRef(string_class);
    if (output == nullptr) return nullptr;
    for (int i = 0; i < 5; ++i) {
        jstring field = env->NewStringUTF(fields[i].c_str());
        if (field == nullptr) return nullptr;
        env->SetObjectArrayElement(output, i, field);
        env->DeleteLocalRef(field);
    }
    return output;
}

static jobjectArray native_enroll(JNIEnv* env, jclass, jstring host, jint port,
                                   jstring key_id, jstring key, jstring android_id) {
    return android_enroll(env, host, port, key_id, key, android_id, false, nullptr, nullptr);
}

static jobjectArray native_enroll_tls(JNIEnv* env, jclass, jstring host, jint port,
                                       jstring key_id, jstring key, jstring android_id,
                                       jstring ca_file, jstring tls_server_name) {
#ifdef DEVICE_AGENT_LAB_RECOVERY
    return nullptr;
#else
    return android_enroll(env, host, port, key_id, key, android_id, true, ca_file, tls_server_name);
#endif
}

static jboolean native_authorization_lost(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lock(g_client_mutex);
    return g_client && g_client->authorization_lost() ? JNI_TRUE : JNI_FALSE;
}

static void stop_android_client(JNIEnv* env);

static bool valid_setup_revision(std::string_view revision) {
    if (revision.size() != 36) return false;
    for (size_t i = 0; i < revision.size(); ++i) {
        const char c = revision[i];
        const bool separator = i == 8 || i == 13 || i == 18 || i == 23;
        if (separator ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

// Both call sites share the implementation. TLS enrollment has a separate
// identity lifecycle and never inherits lab command restrictions or env overrides.
static jint start_android_client(JNIEnv* env, jobject serviceObj, device_agent::Config config,
                                 const std::string& revision, const std::string& recovery_root) {
    const bool tls = config.server.use_tls;
    const bool strict = config.command_stream.require_enrollment_auth;
    if ((strict && !config.valid_strict_command_endpoint()) ||
        ((strict || tls) && (config.auth.device_id.empty() || config.auth.token.empty())) ||
        (tls && (serviceObj == nullptr || !valid_setup_revision(revision)))) {
        return -1;
    }
    if (strict || tls) config.terminal_files = android_terminal_file_configuration(env, serviceObj);
    if (strict || tls) config.terminal_config = android_terminal_config_configuration(env, serviceObj);
    config.mole.enabled = tls && android_mole_enabled(env, serviceObj);
    std::shared_ptr<device_agent::EnrollmentSession> enrollment;
    if (strict || tls) {
        enrollment = std::make_shared<device_agent::EnrollmentSession>(
            std::move(config.auth.token), [revision, tls] { persist_android_revocation(revision, tls); });
        config.auth.token.clear();
    }
    // DeviceClient captures observability readiness at construction. Publish the
    // Service reference and its provider first so the initial sampler is available.
    bool service_ready = false;
    {
        std::lock_guard<std::mutex> lock(g_java_service_mutex);
        if (g_java_service != nullptr) env->DeleteGlobalRef(g_java_service);
        g_java_service = env->NewGlobalRef(serviceObj);
        service_ready = g_java_service != nullptr;
    }
    device_agent::observability::set_android_snapshot_provider(
        service_ready ? collect_android_observability_array : nullptr);
    if (!service_ready) {
        if (tls) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return -1;
        }
        clear_jni_exception(env, "nativeStart.NewGlobalRef");
    }

    auto executor = std::make_shared<device_agent::AndroidExecutor>();
    auto client = std::make_shared<device_agent::DeviceClient>(config, enrollment);

    if (!tls) {
        LOGI("nativeStart: server=%s:%d, device=%s", config.server.host.c_str(), config.server.port,
             config.auth.device_id.c_str());
    }
    if (config.terminal_files.enabled) client->set_terminal_file_upload_transport(android_terminal_file_upload);
    if (config.terminal_config.enabled) client->set_terminal_config_reload(android_terminal_config_reload);
    if (config.mole.enabled && service_ready) {
        using namespace device_agent::observability;
        client->set_mole_platform_probes(
            [] { return decode_mole_android_power(collect_android_mole_fields<MoleAndroidPower>("collectMolePowerSnapshot")); },
            [] { return decode_mole_android_desktop(collect_android_mole_fields<MoleAndroidDesktop>("collectMoleDesktopSnapshot")); });
    }
#ifdef DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE
    device_agent::remotedesktop::setAndroidAssistanceIdentity(
        config.command_stream.require_enrollment_auth ? std::string{} : config.auth.device_id);
    client->set_runtime_capability_provider([pilot = !config.command_stream.require_enrollment_auth] {
        device_agent::capability::RuntimeCapabilities runtime;
        runtime.android_remote_assistance = pilot;
        runtime.remote_desktop_vnc = pilot && device_agent::remotedesktop::androidAssistanceReady();
        return runtime;
    });
#endif

    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        g_client = client;
        g_executor = executor;
    }

    // 存为全局变量，避免 JNI 函数返回后 handler 被析构
    // （command_callback_ 捕获了 handler 引用，handler 必须比 client 活得久）
    g_handler = std::make_unique<device_agent::CommandHandler>(
        [client](const terminal_agent::v1::CommandResult& result) -> bool {
            return client->report_command_result(result);
        });
    g_handler->set_executor(executor);
    g_network_policy = std::make_shared<device_agent::NetworkPolicy>();
    g_p2p_config_store = std::make_shared<device_agent::P2PConfigStore>();
    device_agent::P2PConfigStore::set_global(g_p2p_config_store);
    g_handler->set_p2p_config_store(g_p2p_config_store);
    device_agent::P2PDownloadManager::Callbacks p2pCallbacks;
    p2pCallbacks.on_started = [](const device_agent::DownloadRequest& req, const std::string& localPath) {
        call_p2p_started(req, localPath);
    };
    p2pCallbacks.on_progress = [](const device_agent::DownloadRequest&, const device_agent::DownloadProgress& progress) {
        call_p2p_progress(progress);
    };
    p2pCallbacks.on_complete_with_path = [](const device_agent::DownloadRequest&,
                                            const std::string&,
                                            bool success,
                                            const std::string& error,
                                            device_agent::CompletionPathTelemetry completion_path,
                                            int64_t peer_bytes,
                                            int64_t web_seed_bytes) {
        call_p2p_complete(success, error, completion_path, peer_bytes, web_seed_bytes);
    };
    g_handler->set_download_manager(std::make_shared<device_agent::P2PDownloadManager>(
        p2pCallbacks,
        device_agent::P2PSeedingPolicy::alpha_defaults(),
        g_network_policy));
    LOGI("nativeStart: handler configured with executor + p2p_download_manager");

    client->set_command_callback(
        [client_ptr = client.get(), strict = config.command_stream.require_enrollment_auth]
        (const terminal_agent::v1::Command& cmd) {
            if (!g_handler) return;
            if (strict) {
                client_ptr->report_command_result(g_handler->execute_sync(cmd, cmd.timeout_seconds()));
            } else {
                g_handler->handle(cmd);
            }
        });

    client->start();
#ifdef DEVICE_AGENT_LAB_RECOVERY
    if (service_ready && !recovery_root.empty() && !g_recovery_thread.joinable()) {
        g_recovery_running.store(true);
        g_recovery_thread = device_agent::tasks::start_android_lab_recovery(
            config, g_recovery_running, recovery_root, start_protected_demo, enrollment,
            [client] { client->confirm_enrollment_authorization(); });
    }
#else
    (void)recovery_root;
#endif
    LOGI("device-agent native client started");
    if (!tls) android_show_toast("device-agent connected");

    return 0;
}

static jint start_android(JNIEnv* env, jobject service, device_agent::Config config,
                          const std::string& revision, const std::string& recovery_root) {
    std::lock_guard<std::mutex> lifecycle(g_lifecycle_mutex);
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        if (g_client) return -1;
    }
    try {
        return start_android_client(env, service, std::move(config), revision, recovery_root);
    } catch (const std::exception&) {
        stop_android_client(env);
        LOGE("device-agent native startup failed");
        return -1;
    }
}

static jint Java_com_deviceagent_DeviceAgentService_nativeStart_impl(
    JNIEnv* env, jclass, jobject service, jstring host, jint port, jstring device,
    jstring token, jstring recovery_root, jstring revision) {
    try {
        auto config = device_agent::Config::load_from_env();
        config.server = {jstring_to_std(env, host), port, false};
        config.auth = {jstring_to_std(env, device), jstring_to_std(env, token)};
        config.command_stream.require_enrollment_auth = token != nullptr;
        config.heartbeat.interval_seconds = 10;
        return start_android(env, service, std::move(config), jstring_to_std(env, revision),
                             jstring_to_std(env, recovery_root));
    } catch (const std::exception&) {
        LOGE("device-agent native configuration failed");
        return -1;
    }
}

static jint native_start_enrolled_tls(JNIEnv* env, jclass, jobject service, jstring host, jint port,
                                      jstring device, jstring token, jstring ca_file,
                                      jstring tls_server_name, jstring revision) {
#ifdef DEVICE_AGENT_LAB_RECOVERY
    return -1;
#else
    device_agent::Config config{};
    config.server = {jstring_to_std(env, host), port, true, jstring_to_std(env, ca_file),
                     jstring_to_std(env, tls_server_name)};
    config.auth = {jstring_to_std(env, device), jstring_to_std(env, token)};
    config.heartbeat.interval_seconds = 10;
    return start_android(env, service, std::move(config), jstring_to_std(env, revision), {});
#endif
}

static jint native_start_legacy(JNIEnv* env, jclass clazz, jobject service, jstring host, jint port, jstring device) {
    return Java_com_deviceagent_DeviceAgentService_nativeStart_impl(env, clazz, service, host, port, device,
                                                                   nullptr, nullptr, nullptr);
}

// ─── nativeStop 实现 ───────────────────────────────────
static void stop_android_client(JNIEnv* env) {
    LOGI("nativeStop called");
#ifdef DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE
    device_agent::remotedesktop::setAndroidAssistanceIdentity({});
#endif
#ifdef DEVICE_AGENT_LAB_RECOVERY
    g_recovery_running.store(false);
    if (g_recovery_thread.joinable()) g_recovery_thread.join();
#endif
    std::shared_ptr<device_agent::DeviceClient> client;
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        client = g_client;
    }
    // 先停止并 join DeviceClient 的 sampler/上报线程，collector 不再访问 JNI。
    if (client) client->stop();
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        g_client.reset();
        g_handler.reset();
        device_agent::P2PConfigStore::set_global(nullptr);
        g_p2p_config_store.reset();
        g_network_policy.reset();
        g_executor.reset();
    }
    device_agent::observability::set_android_snapshot_provider(nullptr);
    device_agent::set_network_info_provider(nullptr);
    {
        std::lock_guard<std::mutex> lock(g_java_service_mutex);
        if (g_java_service != nullptr) {
            env->DeleteGlobalRef(g_java_service);
            g_java_service = nullptr;
        }
    }
}

static void Java_com_deviceagent_DeviceAgentService_nativeStop_impl(JNIEnv* env, jclass) {
    std::lock_guard<std::mutex> lifecycle(g_lifecycle_mutex);
    stop_android_client(env);
}

// ─── nativeOnNetworkChanged 实现 ────────────────────────
// Kotlin签名: nativeOnNetworkChanged(isCellular, isWifi): Unit
static void Java_com_deviceagent_DeviceAgentService_nativeOnNetworkChanged_impl(
    JNIEnv* env,
    jclass clazz,
    jboolean isCellular,
    jboolean isWifi) {

    (void)env;
    (void)clazz;

    device_agent::NetworkType type = device_agent::NetworkType::NONE;
    if (isWifi == JNI_TRUE) {
        type = device_agent::NetworkType::WIFI;
    } else if (isCellular == JNI_TRUE) {
        type = device_agent::NetworkType::CELLULAR;
    } else {
        type = device_agent::NetworkType::NONE;
    }

    std::shared_ptr<device_agent::NetworkPolicy> policy;
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        policy = g_network_policy;
    }
    if (policy) {
        policy->on_network_changed(type);
    }
}

// ─── nativeReportReleaseStatus 实现 ──────────────────────
// Kotlin签名: nativeReportReleaseStatus(batchId, fileId, status, downloadedBytes, errorCode, errorMessage, completionPath, peerBytes, webSeedBytes): Boolean
static jboolean Java_com_deviceagent_DeviceAgentService_nativeReportReleaseStatus_impl(
    JNIEnv* env,
    jclass,
    jstring jBatchId,
    jstring jFileId,
    jstring jStatus,
    jlong jDownloadedBytes,
    jstring jErrorCode,
    jstring jErrorMessage,
    jint jCompletionPath,
    jlong jPeerBytes,
    jlong jWebSeedBytes) {

    if (g_client == nullptr) {
        LOGI("nativeReportReleaseStatus: g_client is null, skipping");
        return JNI_FALSE;
    }

    terminal_agent::v1::ReleaseStatusRequest req;

    const char* str = env->GetStringUTFChars(jBatchId, nullptr);
    req.set_batch_id(str);
    env->ReleaseStringUTFChars(jBatchId, str);

    str = env->GetStringUTFChars(jFileId, nullptr);
    req.set_file_id(str);
    env->ReleaseStringUTFChars(jFileId, str);

    str = env->GetStringUTFChars(jStatus, nullptr);
    req.set_status(parseReleaseDeviceStatus(str));
    env->ReleaseStringUTFChars(jStatus, str);

    req.set_downloaded_bytes(jDownloadedBytes);
    req.set_completion_path(parseCompletionPath(jCompletionPath));
    req.set_peer_bytes(jPeerBytes);
    req.set_web_seed_bytes(jWebSeedBytes);

    if (jErrorCode != nullptr) {
        str = env->GetStringUTFChars(jErrorCode, nullptr);
        req.set_error_code(parseReleaseErrorCode(str));
        env->ReleaseStringUTFChars(jErrorCode, str);
    }
    if (jErrorMessage != nullptr) {
        str = env->GetStringUTFChars(jErrorMessage, nullptr);
        req.set_error_message(str);
        env->ReleaseStringUTFChars(jErrorMessage, str);
    }

    req.set_timestamp(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    bool ok = g_client->report_release_status(req);
    return ok ? JNI_TRUE : JNI_FALSE;
}

// ─── onUpgradeApp 实现 ─────────────────────────────────
// Kotlin: onUpgradeApp(apkUrl: String, md5: String, commandId: String)
// JNI:    (JNIEnv*, jclass, jstring(url), jstring(md5), jstring(commandId)) → void
// ─── onDownloadReady 实现 ────────────────────────────────
// Kotlin: onDownloadReady(batchId, fileId, fileType, downloadUrl, sha256, fileSize, commandId)
// JNI:    (JNIEnv*, jclass, jstring x7, jlong(fileSize)) → void
// JNI:    (JNIEnv*, jclass, jstring x6) → void
