#include "remotedesktop/platform/android/android_remote_assistance.h"

#include "logger/logger.h"
#include "remotedesktop/rfb/rfb_server.h"
#include "remotedesktop/tunnel/tunnel_client.h"

#include <jni.h>
#include <pthread.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <csignal>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>

namespace device_agent::remotedesktop {
namespace {

using tunnel::TunnelClientConfig;
constexpr int max_dimension = 4096;

enum class InputKind : jint { release, press, back, home, recents };

struct InputEvent {
    int x, y;
    InputKind kind;
};

class ProjectionSession : public IScreenCapturer, public IInputInjector {
public:
    ProjectionSession(jlong generation, TunnelClientConfig config, bool attended)
        : generation(generation), width_(config.screen_w), height_(config.screen_h),
          rfb_(*this, *this, "DeviceOps Android"), tunnel_(std::move(config), rfb_) {
        tunnel_.enableAssistance(
            [this, attended](bool connected) {
                if (!connected && attended) stop();
                ready_.store(connected && !stopped_.load());
                if (stopped_.load()) ready_.store(false);
            },
            [this] { return state() >= 2; },
            [this, attended](bool viewing) {
                {
                    const std::lock_guard lock(mutex_);
                    if (viewing) ++viewer_generation_;
                    viewing_.store(viewing);
                    input_.clear();
                    held_navigation_ = 0;
                    pressed_ = false;
                    previous_ = {};
                }
                if (!viewing && attended) stop();
            });
        worker_ = std::thread([this] {
            {
                std::unique_lock lock(mutex_);
                first_frame_.wait(lock, [this] { return stopped_.load() || !latest_.bgra.empty(); });
            }
            if (stopped_.load()) return;
            sigset_t signals;
            sigemptyset(&signals);
            sigaddset(&signals, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &signals, nullptr);
            std::string error;
            tunnel_.run(stopped_, error);
            if (!error.empty() && !stopped_.load()) LOG_WARN("Android remote assistance relay ended: " + error);
            stop();
        });
    }

    ~ProjectionSession() {
        stop();
        worker_.join();
    }

    int state() const {
        if (stopped_.load()) return 0;
        if (!ready_.load()) return 1;
        return viewing_.load() ? 3 : 2;
    }

    void stop() {
        if (stopped_.exchange(true)) return;
        ready_.store(false);
        first_frame_.notify_all();
        tunnel_.interruptAssistance();
    }

    bool frame(const uint8_t* pixels, size_t size, int stride, int pixel_stride, int width, int height) {
        if (stopped_.load()) return false;
        if (!pixels || width != width_ || height != height_ || pixel_stride != 4 || stride < width * 4 ||
            size < static_cast<size_t>(stride) * (height - 1) + width * 4) return false;
        ScreenFrame next;
        next.width = static_cast<uint16_t>(width);
        next.height = static_cast<uint16_t>(height);
        next.stride = width * 4;
        next.bgra.resize(static_cast<size_t>(next.stride) * height);
        for (int y = 0; y < height; ++y) {
            const auto* src = pixels + static_cast<size_t>(y) * stride;
            auto* dst = next.bgra.data() + static_cast<size_t>(y) * next.stride;
            for (int x = 0; x < width; ++x, src += 4, dst += 4) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
        }
        {
            const std::lock_guard lock(mutex_);
            if (stopped_.load()) return false;
            latest_ = std::move(next);
        }
        first_frame_.notify_one();
        return true;
    }

    bool capture(ScreenFrame& output, std::string& error) override {
        const std::lock_guard lock(mutex_);
        if (state() < 2 || latest_.bgra.empty()) {
            error = "Android projection is no longer authorized";
            return false;
        }
        output = latest_;
        output.dirty_rects = computeTileDirtyRects(previous_, output);
        previous_ = latest_;
        return true;
    }

    bool keyEvent(uint32_t keysym, bool down, std::string& error) override {
        const std::lock_guard lock(mutex_);
        if (state() != 3) return false;
        InputKind kind;
        switch (keysym) {
            case 0x1008ff26: kind = InputKind::back; break;    // XF86Back
            case 0x1008ff18: kind = InputKind::home; break;    // XF86HomePage
            case 0x1008ff7f: kind = InputKind::recents; break; // XF86TaskPane
            default: return true;
        }
        const unsigned bit = 1u << static_cast<unsigned>(kind);
        if (down) {
            held_navigation_ |= bit;
            return true;
        }
        if (!(held_navigation_ & bit)) return true;
        held_navigation_ &= ~bit;
        return enqueue({0, 0, kind}, error);
    }

    bool pointerEvent(uint8_t mask, uint16_t x, uint16_t y, std::string& error) override {
        const std::lock_guard lock(mutex_);
        if (state() != 3) {
            error = "Android remote input is no longer authorized";
            return false;
        }
        const bool pressed = (mask & 1) != 0;
        if (!pressed && !pressed_) return true;
        const auto px = std::min<int>(x, width_ - 1);
        const auto py = std::min<int>(y, height_ - 1);
        if (pressed == pressed_ && px == last_x_ && py == last_y_) return true;
        if (!enqueue({px, py, pressed ? InputKind::press : InputKind::release}, error)) return false;
        pressed_ = pressed;
        last_x_ = px;
        last_y_ = py;
        return true;
    }

    int viewerGeneration() {
        const std::lock_guard lock(mutex_);
        return state() == 3 ? viewer_generation_ : 0;
    }

    std::vector<jint> takeInput(int viewer) {
        const std::lock_guard lock(mutex_);
        if (state() != 3 || viewer != viewer_generation_) return {};
        std::vector<jint> batch;
        batch.reserve(input_.size() * 3);
        while (!input_.empty()) {
            const auto event = input_.front();
            input_.pop_front();
            batch.insert(batch.end(), {event.x, event.y, static_cast<jint>(event.kind)});
        }
        return batch;
    }

    const jlong generation;

private:
    bool enqueue(InputEvent event, std::string& error) {
        if (input_.size() >= 128) {
            error = "Android remote input queue is full";
            return false;
        }
        input_.push_back(event);
        return true;
    }

    const int width_, height_;
    std::mutex mutex_;
    std::condition_variable first_frame_;
    ScreenFrame latest_, previous_;
    std::deque<InputEvent> input_;
    int viewer_generation_ = 0;
    unsigned held_navigation_ = 0;
    int last_x_ = -1, last_y_ = -1;
    bool pressed_ = false;
    std::atomic<bool> stopped_{false}, ready_{false}, viewing_{false};
    rfb::RfbServer rfb_;
    tunnel::TunnelClient tunnel_;
    std::thread worker_;
};

std::mutex session_mutex;
std::string agent_identity;
std::shared_ptr<ProjectionSession> active;

std::shared_ptr<ProjectionSession> forGeneration(jlong generation) {
    const std::lock_guard lock(session_mutex);
    return active && active->generation == generation ? active : nullptr;
}

std::string value(JNIEnv* env, jstring input) {
    if (!input) return {};
    const char* chars = env->GetStringUTFChars(input, nullptr);
    if (!chars) return {};
    std::string result(chars);
    env->ReleaseStringUTFChars(input, chars);
    return result;
}
}  // namespace

void setAndroidAssistanceIdentity(std::string device_id) {
    const std::lock_guard lock(session_mutex);
    if (active) active->stop();
    agent_identity = std::move(device_id);
}

bool androidAssistanceReady() {
    const std::lock_guard lock(session_mutex);
    return active && active->state() >= 2;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_open(JNIEnv* env, jobject, jlong generation,
    jstring endpoint, jstring token, jstring server_name, jstring certificate, jint width, jint height,
    jboolean attended) {
    if (width < 1 || width > max_dimension || height < 1 || height > max_dimension) return JNI_FALSE;
    TunnelClientConfig config;
    config.token = value(env, token);
    config.server_name = value(env, server_name);
    config.ca_file = value(env, certificate);
    config.screen_w = width;
    config.screen_h = height;
    config.heartbeat_seconds = 3;
    std::string error;
    if (config.token.empty() || config.token.find_first_of("\r\n\t") != std::string::npos ||
        config.ca_file.empty() || config.server_name.empty() ||
        !tunnel::splitHostPort(value(env, endpoint), config.relay_host, config.relay_port, error)) {
        return JNI_FALSE;
    }
    const std::lock_guard lock(session_mutex);
    if (active || agent_identity.empty() || agent_identity.find_first_of("\r\n\t") != std::string::npos) {
        return JNI_FALSE;
    }
    config.device_id = agent_identity;
    active = std::make_shared<ProjectionSession>(generation, std::move(config), attended == JNI_TRUE);
    return JNI_TRUE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_offer(JNIEnv* env, jobject, jlong generation,
    jobject buffer, jint stride, jint pixel_stride, jint width, jint height) {
    const auto session = forGeneration(generation);
    const auto capacity = env->GetDirectBufferCapacity(buffer);
    if (!session || capacity <= 0) return JNI_FALSE;
    return session->frame(static_cast<const uint8_t*>(env->GetDirectBufferAddress(buffer)),
                          static_cast<size_t>(capacity), stride, pixel_stride, width, height) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_state(JNIEnv*, jobject, jlong generation) {
    const auto session = forGeneration(generation);
    return session ? session->state() : 0;
}

extern "C" JNIEXPORT jint JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_viewerGeneration(JNIEnv*, jobject, jlong generation) {
    const auto session = forGeneration(generation);
    return session ? session->viewerGeneration() : 0;
}

extern "C" JNIEXPORT jintArray JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_takeInput(JNIEnv* env, jobject, jlong generation, jint viewer) {
    const auto session = forGeneration(generation);
    if (!session) return nullptr;
    const auto batch = session->takeInput(viewer);
    if (batch.empty()) return nullptr;
    auto result = env->NewIntArray(static_cast<jsize>(batch.size()));
    if (result) env->SetIntArrayRegion(result, 0, static_cast<jsize>(batch.size()), batch.data());
    return result;
}

extern "C" JNIEXPORT void JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_revoke(JNIEnv*, jobject, jlong generation) {
    if (const auto session = forGeneration(generation)) session->stop();
}

extern "C" JNIEXPORT void JNICALL
Java_com_deviceagent_RemoteAssistanceBridge_close(JNIEnv*, jobject, jlong generation) {
    std::shared_ptr<ProjectionSession> retired;
    {
        const std::lock_guard lock(session_mutex);
        if (active && active->generation == generation) retired = std::move(active);
    }
    if (retired) retired->stop();
}

}  // namespace device_agent::remotedesktop
