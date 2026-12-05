#include "recovery_qr.hpp"

#include "qrcodegen.hpp"

namespace plna::shell {

RecoveryQrMatrix EncodeRecoveryQr(std::string_view secret) {
  RecoveryQrMatrix out;
  if (secret.empty() || secret.size() > 128) return out;
  try {
    const auto payload = RecoveryQrPayload(secret);
    const auto qr = qrcodegen::QrCode::encodeText(
        payload.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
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

}  // namespace plna::shell
