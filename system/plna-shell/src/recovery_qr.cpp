#include "recovery_qr.hpp"

#include "qrcodegen.hpp"

namespace plna::shell {
namespace {

RecoveryQrMatrix EncodePayload(std::string_view payload) {
  RecoveryQrMatrix out;
  if (payload.empty() || payload.size() > 256) return out;
  try {
    const std::string text(payload);
    const auto qr = qrcodegen::QrCode::encodeText(
        text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    out.size = qr.getSize();
    out.modules.assign(static_cast<size_t>(out.size * out.size), 0);
    for (int y = 0; y < out.size; ++y) {
      for (int x = 0; x < out.size; ++x) {
        if (qr.getModule(x, y)) {
          out.modules[static_cast<size_t>(y * out.size + x)] = 1;
        }
      }
    }
  } catch (...) {
    out = {};
  }
  return out;
}

}  // namespace

RecoveryQrMatrix EncodeRecoveryQr(std::string_view secret) {
  if (secret.empty() || secret.size() > 128) return {};
  return EncodePayload(RecoveryQrPayload(secret));
}

RecoveryQrMatrix EncodeRecoveryQrPayload(std::string_view payload) {
  return EncodePayload(payload);
}

}  // namespace plna::shell
