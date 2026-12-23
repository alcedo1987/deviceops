#pragma once

#include <algorithm>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <grpcpp/grpcpp.h>

namespace device_agent {

// One Android enrollment revision owns the token across both transports.
class EnrollmentSession {
public:
    EnrollmentSession(std::string token, std::function<void()> persist_revocation)
        : token_(std::move(token)), persist_revocation_(std::move(persist_revocation)) {}

    class Call {
    public:
        Call(EnrollmentSession* session, grpc::ClientContext& ctx, const std::string& device,
             const std::string& legacy_token, bool metadata = true, bool required = false) : ctx_(ctx) {
            if (required && (device.empty() || (!session && legacy_token.empty()))) {
                allowed_ = false;
                return;
            }
            if (session) {
                std::lock_guard<std::mutex> lock(session->mu_);
                if (session->token_.empty()) {
                    allowed_ = false;
                    return;
                }
                ctx_.AddMetadata("x-device-id", device);
                ctx_.AddMetadata("x-device-token", session->token_);
                session->in_flight_.insert(&ctx_);
                session_ = session;
            } else if (metadata) {
                ctx_.AddMetadata("x-device-id", device);
                ctx_.AddMetadata("x-device-token", legacy_token);
            }
        }

        Call(const Call&) = delete;
        Call& operator=(const Call&) = delete;
        ~Call() {
            if (session_) {
                std::lock_guard<std::mutex> lock(session_->mu_);
                session_->in_flight_.erase(&ctx_);
            }
        }
        explicit operator bool() const { return allowed_; }

    private:
        grpc::ClientContext& ctx_;
        EnrollmentSession* session_ = nullptr;
        bool allowed_ = true;
    };

    bool active() const {
        std::lock_guard<std::mutex> lock(mu_);
        return !token_.empty();
    }

    bool mole_credential_ready() const {
        std::lock_guard<std::mutex> lock(mu_);
        return token_.size() == 64 && std::all_of(token_.begin(), token_.end(), [](char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        });
    }

    // The fixture-only HTTPS carrier needs the same current credential as the
    // enrolled gRPC connection. Never retain a duplicate in transport setup.
    bool WithOTAFixtureCredential(const std::function<void(const std::string&)>& use) const {
        std::string token;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (token_.empty()) return false;
            token = token_;
        }
        struct Erase {
            std::string& token;
            ~Erase() { std::fill(token.begin(), token.end(), '\0'); }
        } erase{token};
        use(token);
        return true;
    }

    void revoke() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (token_.empty()) return;
            std::fill(token_.begin(), token_.end(), '\0');
            token_.clear();
            // TryCancel also covers contexts admitted before starting their RPC.
            for (auto* ctx : in_flight_) ctx->TryCancel();
        }
        persist_revocation_();
    }

    static bool permanently_rejected(const grpc::Status& status) {
        if (status.error_code() != grpc::StatusCode::UNAUTHENTICATED) return false;
        const auto& message = status.error_message();
        return message == "enrollment credential inactive or invalid" ||
               message == "device enrollment inactive" || message == "device enrollment revoked";
    }

private:
    mutable std::mutex mu_;
    std::string token_;
    std::set<grpc::ClientContext*> in_flight_;
    std::function<void()> persist_revocation_;
};

}  // namespace device_agent
