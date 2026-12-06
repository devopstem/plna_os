#include <fcntl.h>
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cairo/cairo.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#if defined(PLNA_HAVE_ZBAR)
#include <zbar.h>
#endif

#include "plna/crypto/base64.hpp"
#include "plna/hal/sysfs.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void OnSignal(int) { g_stop = 1; }

constexpr uint64_t kMaxPngBytes = 8ull * 1024ull * 1024ull;
constexpr uint32_t kMaxEdge = 4096;

bool IsStrictlyInside(const fs::path& root, const fs::path& file) {
  const auto base = root.lexically_normal();
  const auto full = file.lexically_normal();
  auto bi = base.begin();
  auto fi = full.begin();
  for (; bi != base.end() && fi != full.end(); ++bi, ++fi) {
    if (*bi != *fi) return false;
  }
  if (bi != base.end()) return false;
  return fi != full.end();
}

// QR PNG inbox only: data/system/oobe_qr.png or data/system/qr/*.png
// (not the whole sysroot). Symlinks that leave the inbox are DENIED.
bool ResolvePngUnderRoot(const fs::path& root, const std::string& raw,
                         fs::path& out, std::string& error) {
  if (raw.empty() || raw.size() > 4096 ||
      raw.find('\0') != std::string::npos) {
    error = "DENIED: png_path";
    return false;
  }
  std::error_code ec;
  const fs::path canon_root = fs::weakly_canonical(root, ec);
  if (ec || canon_root.empty() || !canon_root.is_absolute()) {
    error = "DENIED: sysroot";
    return false;
  }
  if (!fs::is_directory(canon_root, ec) || ec) {
    error = "DENIED: sysroot";
    return false;
  }
  fs::path candidate{raw};
  if (candidate.is_relative()) candidate = canon_root / candidate;
  const fs::path canon = fs::weakly_canonical(candidate, ec);
  if (ec || canon.empty() || !canon.is_absolute()) {
    error = "DENIED: png_path escape";
    return false;
  }
  const fs::path oobe_drop = canon_root / "data" / "system" / "oobe_qr.png";
  const fs::path qr_inbox = canon_root / "data" / "system" / "qr";
  const bool in_drop = (canon == oobe_drop);
  const bool in_inbox = IsStrictlyInside(qr_inbox, canon) &&
                        canon.extension() == ".png";
  if (!in_drop && !in_inbox) {
    error = "DENIED: png_path inbox";
    return false;
  }
  out = canon;
  return true;
}

bool ReadRegularFile(const fs::path& path, std::vector<uint8_t>& out,
                     std::string& error) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    error = "DENIED: png_path";
    return false;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      static_cast<uint64_t>(st.st_size) > kMaxPngBytes) {
    ::close(fd);
    error = "DENIED: png_path";
    return false;
  }
  std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < buf.size()) {
    const ssize_t n = ::read(fd, buf.data() + off, buf.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      error = "DENIED: png_path";
      return false;
    }
    if (n == 0) break;
    off += static_cast<size_t>(n);
  }
  ::close(fd);
  if (off != buf.size()) {
    error = "DENIED: png_path";
    return false;
  }
  out = std::move(buf);
  return true;
}

bool PngDims(const std::vector<uint8_t>& png, uint32_t& width,
             uint32_t& height) {
  static const uint8_t kSig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
  if (png.size() < 24 || png.size() > kMaxPngBytes) return false;
  if (std::memcmp(png.data(), kSig, 8) != 0) return false;
  const uint32_t chunk_len = (uint32_t(png[8]) << 24) | (uint32_t(png[9]) << 16) |
                             (uint32_t(png[10]) << 8) | uint32_t(png[11]);
  if (chunk_len != 13 || std::memcmp(png.data() + 12, "IHDR", 4) != 0) {
    return false;
  }
  width = (uint32_t(png[16]) << 24) | (uint32_t(png[17]) << 16) |
          (uint32_t(png[18]) << 8) | uint32_t(png[19]);
  height = (uint32_t(png[20]) << 24) | (uint32_t(png[21]) << 16) |
           (uint32_t(png[22]) << 8) | uint32_t(png[23]);
  if (width == 0 || height == 0 || width > kMaxEdge || height > kMaxEdge) {
    return false;
  }
  const uint64_t pixels = uint64_t(width) * uint64_t(height);
  return pixels <= uint64_t(kMaxEdge) * uint64_t(kMaxEdge);
}

struct PngMem {
  const uint8_t* data = nullptr;
  size_t len = 0;
  size_t off = 0;
};

bool PngToGray(const std::vector<uint8_t>& png, uint32_t expect_w,
               uint32_t expect_h, std::vector<uint8_t>& gray) {
  PngMem mem{png.data(), png.size(), 0};
  auto read_png = [](void* closure, unsigned char* data,
                     unsigned int length) -> cairo_status_t {
    auto* m = static_cast<PngMem*>(closure);
    if (static_cast<size_t>(length) > m->len - m->off) {
      return CAIRO_STATUS_READ_ERROR;
    }
    std::memcpy(data, m->data + m->off, length);
    m->off += length;
    return CAIRO_STATUS_SUCCESS;
  };
  cairo_surface_t* surface =
      cairo_image_surface_create_from_png_stream(read_png, &mem);
  if (!surface || cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS) {
    if (surface) cairo_surface_destroy(surface);
    return false;
  }
  cairo_surface_flush(surface);
  const auto fmt = cairo_image_surface_get_format(surface);
  const int w = cairo_image_surface_get_width(surface);
  const int h = cairo_image_surface_get_height(surface);
  const int stride = cairo_image_surface_get_stride(surface);
  const unsigned char* pixels = cairo_image_surface_get_data(surface);
  if ((fmt != CAIRO_FORMAT_ARGB32 && fmt != CAIRO_FORMAT_RGB24) ||
      w <= 0 || h <= 0 || static_cast<uint32_t>(w) != expect_w ||
      static_cast<uint32_t>(h) != expect_h || pixels == nullptr ||
      stride < w * 4) {
    cairo_surface_destroy(surface);
    return false;
  }
  gray.assign(static_cast<size_t>(w) * static_cast<size_t>(h), 0);
  for (int y = 0; y < h; ++y) {
    const unsigned char* row =
        pixels + static_cast<size_t>(y) * static_cast<size_t>(stride);
    for (int x = 0; x < w; ++x) {
      uint32_t pix = 0;
      std::memcpy(&pix, row + static_cast<size_t>(x) * 4u, 4);
      const unsigned r = (pix >> 16) & 0xffu;
      const unsigned g = (pix >> 8) & 0xffu;
      const unsigned b = pix & 0xffu;
      gray[static_cast<size_t>(y) * static_cast<size_t>(w) +
           static_cast<size_t>(x)] =
          static_cast<uint8_t>((r * 77u + g * 150u + b * 29u) >> 8);
    }
  }
  cairo_surface_destroy(surface);
  return gray.size() == static_cast<size_t>(expect_w) * expect_h;
}

// Empty symbol list is success (count 0). Callers fail closed on that.
bool ScanQr(const std::vector<uint8_t>& gray, uint32_t width, uint32_t height,
            std::vector<std::string>& texts, std::string& error) {
#if !defined(PLNA_HAVE_ZBAR)
  (void)gray;
  (void)width;
  (void)height;
  (void)texts;
  error = "DENIED: zbar unavailable";
  return false;
#else
  const uint64_t nbytes = uint64_t(width) * uint64_t(height);
  if (gray.size() != nbytes ||
      nbytes > static_cast<uint64_t>(std::numeric_limits<unsigned long>::max())) {
    error = "DENIED: png";
    return false;
  }
  try {
    zbar::ImageScanner scanner;
    scanner.enable_cache(false);
    if (scanner.set_config(zbar::ZBAR_NONE, zbar::ZBAR_CFG_ENABLE, 0) != 0 ||
        scanner.set_config(zbar::ZBAR_QRCODE, zbar::ZBAR_CFG_ENABLE, 1) != 0) {
      error = "DENIED: decode";
      return false;
    }
    zbar::Image image(width, height, "Y800", gray.data(),
                      static_cast<unsigned long>(gray.size()));
    const int n = scanner.scan(image);
    if (n < 0) {
      error = "DENIED: decode";
      return false;
    }
    texts.clear();
    for (zbar::Image::SymbolIterator it = image.symbol_begin();
         it != image.symbol_end(); ++it) {
      texts.push_back(it->get_data());
    }
    return true;
  } catch (const std::exception&) {
    error = "DENIED: decode";
    return false;
  }
#endif
}

bool DecodePngQr(const std::vector<uint8_t>& png, std::vector<std::string>& texts,
                 std::string& error) {
  uint32_t w = 0;
  uint32_t h = 0;
  if (!PngDims(png, w, h)) {
    error = "DENIED: png";
    return false;
  }
  std::vector<uint8_t> gray;
  if (!PngToGray(png, w, h, gray)) {
    error = "DENIED: png";
    return false;
  }
  return ScanQr(gray, w, h, texts, error);
}

std::vector<std::string> ListVideoNodes() {
  std::vector<std::string> out;
  for (const auto& n : plna::hal::ProbeVideoNodes()) {
    out.push_back(n.get<std::string>());
  }
  return out;
}

nlohmann::json ProbeV4L2(const std::string& path) {
  nlohmann::json j{{"path", path}, {"open", false}};
  const int fd = ::open(path.c_str(), O_RDWR | O_NONBLOCK);
  if (fd < 0) {
    j["error"] = "open failed";
    return j;
  }
  v4l2_capability cap{};
  if (::ioctl(fd, VIDIOC_QUERYCAP, &cap) == 0) {
    j["open"] = true;
    j["driver"] = reinterpret_cast<const char*>(cap.driver);
    j["card"] = reinterpret_cast<const char*>(cap.card);
    j["bus"] = reinterpret_cast<const char*>(cap.bus_info);
    j["capture"] = (cap.device_caps & V4L2_CAP_VIDEO_CAPTURE) != 0;
  } else {
    j["error"] = "VIDIOC_QUERYCAP failed";
  }
  ::close(fd);
  return j;
}

// Apps never touch V4L2. Still capture is mediated; for now we generate a
// signed-looking still (PNG) tagged with package id. Real V4L2 grab comes later.
std::vector<uint8_t> MakeStillPng(const std::string& package, int w, int h) {
  cairo_surface_t* surface =
      cairo_image_surface_create(CAIRO_FORMAT_ARGB32, w, h);
  cairo_t* cr = cairo_create(surface);
  cairo_set_source_rgb(cr, 0.05, 0.08, 0.1);
  cairo_paint(cr);
  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                         CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 28);
  cairo_move_to(cr, 24, 48);
  cairo_show_text(cr, "PLNA CAMERA");
  cairo_set_font_size(cr, 14);
  cairo_set_source_rgb(cr, 0.85, 0.9, 0.95);
  cairo_move_to(cr, 24, 84);
  cairo_show_text(cr, ("package: " + package).c_str());
  cairo_move_to(cr, 24, 110);
  cairo_show_text(cr, "mode: still (mediated)");
  // Fake viewfinder frame
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.35);
  cairo_rectangle(cr, 24, 140, w - 48, h - 180);
  cairo_stroke(cr);
  cairo_set_source_rgba(cr, 0.1, 0.5, 0.2, 0.25);
  cairo_rectangle(cr, 24, 140, w - 48, h - 180);
  cairo_fill(cr);

  // Encode in-memory — never write a world-shared /tmp path.
  std::vector<uint8_t> bytes;
  auto write_png = [](void* closure, const unsigned char* data,
                      unsigned int length) -> cairo_status_t {
    auto* out = static_cast<std::vector<uint8_t>*>(closure);
    out->insert(out->end(), data, data + length);
    return CAIRO_STATUS_SUCCESS;
  };
  cairo_surface_write_to_png_stream(surface, write_png, &bytes);
  cairo_destroy(cr);
  cairo_surface_destroy(surface);
  return bytes;
}

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req,
                             const fs::path& root) {
  plna::ipc::Response resp;
  resp.id = req.id;
  try {
    if (req.method == "status") {
      const auto nodes = ListVideoNodes();
      nlohmann::json probes = nlohmann::json::array();
      for (const auto& n : nodes) probes.push_back(ProbeV4L2(n));
      resp.ok = true;
      resp.body = {
          {"service", "camerad"},
          {"version", 2},
          {"mode", "still-first"},
          {"video_nodes", nodes},
          {"v4l2", probes},
          {"methods",
           {"status", "list_devices", "capture_still", "decode_qr"}},
      };
    } else if (req.method == "list_devices") {
      nlohmann::json devices = nlohmann::json::array();
      for (const auto& n : ListVideoNodes()) {
        auto p = ProbeV4L2(n);
        p["mediated"] = true;
        devices.push_back(p);
      }
      if (devices.empty()) {
        devices.push_back(
            {{"path", "synthetic:plna-still"}, {"mediated", true}});
      }
      resp.ok = true;
      resp.body = {{"devices", devices}};
    } else if (req.method == "capture_still") {
      int w = req.body.value("width", 640);
      int h = req.body.value("height", 480);
      if (w < 16) w = 16;
      if (h < 16) h = 16;
      if (w > 4096) w = 4096;
      if (h > 4096) h = 4096;
      // Full V4L2 frame grab → PNG is next; mediated synthetic until then,
      // but we report real V4L2 presence via ProbeV4L2.
      auto png = MakeStillPng(req.package, w, h);
      const auto nodes = ListVideoNodes();
      std::string source = "synthetic";
      if (!nodes.empty()) {
        source = "synthetic+v4l2-present";
        auto p = ProbeV4L2(nodes.front());
        if (p.value("open", false)) source = "synthetic+v4l2-open-ok";
      }
      resp.ok = true;
      resp.body = {
          {"mime", "image/png"},
          {"width", w},
          {"height", h},
          {"bytes", png.size()},
          {"png_b64", plna::crypto::Base64Encode(png)},
          {"source", source},
      };
    } else if (req.method == "decode_qr") {
      if (!req.body.is_object()) {
        resp.ok = false;
        resp.error = "DENIED: body";
        return resp;
      }
      std::string png_b64;
      std::string png_path;
      if (req.body.contains("png_b64") && !req.body["png_b64"].is_null()) {
        if (!req.body["png_b64"].is_string()) {
          resp.ok = false;
          resp.error = "DENIED: png_b64";
          return resp;
        }
        png_b64 = req.body["png_b64"].get<std::string>();
      }
      if (req.body.contains("png_path") && !req.body["png_path"].is_null()) {
        if (!req.body["png_path"].is_string()) {
          resp.ok = false;
          resp.error = "DENIED: png_path";
          return resp;
        }
        png_path = req.body["png_path"].get<std::string>();
      }
      const bool has_b64 = !png_b64.empty();
      const bool has_path = !png_path.empty();
      if (has_b64 && has_path) {
        resp.ok = false;
        resp.error = "DENIED: ambiguous";
        return resp;
      }
      if (!has_b64 && !has_path) {
        resp.ok = false;
        resp.error = "DENIED: body";
        return resp;
      }
      std::vector<uint8_t> png;
      if (has_b64) {
        if (png_b64.size() > kMaxPngBytes * 2) {
          resp.ok = false;
          resp.error = "DENIED: png_b64";
          return resp;
        }
        png = plna::crypto::Base64Decode(png_b64);
        if (png.empty() || png.size() > kMaxPngBytes) {
          resp.ok = false;
          resp.error = "DENIED: png_b64";
          return resp;
        }
      } else {
        fs::path jailed;
        std::string jail_err;
        if (!ResolvePngUnderRoot(root, png_path, jailed, jail_err)) {
          resp.ok = false;
          resp.error = jail_err;
          return resp;
        }
        if (!ReadRegularFile(jailed, png, jail_err)) {
          resp.ok = false;
          resp.error = jail_err;
          return resp;
        }
      }
      std::vector<std::string> texts;
      std::string dec_err;
      if (!DecodePngQr(png, texts, dec_err)) {
        resp.ok = false;
        resp.error = dec_err.empty() ? "DENIED: decode" : dec_err;
        return resp;
      }
      resp.ok = true;
      resp.body = {{"texts", texts}, {"count", texts.size()}};
    } else {
      resp.ok = false;
      resp.error = "unknown method";
    }
  } catch (const std::exception& ex) {
    resp.ok = false;
    resp.error = ex.what();
  }
  return resp;
}

int CmdServe(const std::vector<std::string>& args) {
  fs::path root = "sysroot";
  for (size_t i = 0; i < args.size(); ++i) {
    if (args[i] == "--root" && i + 1 < args.size()) root = args[++i];
  }
  fs::create_directories(root / "run" / "plna-ipc");
  const auto sock = (root / "run" / "plna-ipc" / "camerad.sock").string();
  {
    const std::string boot_secret = plna::ipc::DefaultIpcSecret();
    if (!plna::ipc::ScaffoldIpcSecretAllowed(boot_secret)) {
      std::cerr << "camerad: DENIED default plna-dev-secret "
                   "(set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)\n";
      return 2;
    }
  }

  const int lfd = plna::ipc::ListenUnix(sock);
  if (lfd < 0) {
    std::cerr << "camerad: listen failed\n";
    return 1;
  }
  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  std::cout << "camerad: listening on " << sock << std::endl;

  while (!g_stop) {
    const int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (g_stop) break;
      continue;
    }
    std::string raw;
    plna::ipc::Response resp;
    if (!plna::ipc::ReadFrame(cfd, raw)) {
      plna::ipc::CloseFd(cfd);
      continue;
    }
    try {
      if (!plna::ipc::AcceptBrokerPeer(cfd)) {
        resp.ok = false;
        resp.error = "DENIED: peer not ipcd";
      } else {
        auto req = plna::ipc::ParseBackendRequest(raw);
        const std::string secret = plna::ipc::DefaultIpcSecret();
        if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                            req.gateway, secret)) {
          resp.ok = false;
          resp.id = req.id;
          resp.error = "DENIED: backend gateway (call via ipcd)";
        } else {
          resp = Handle(req, root);
        }
      }
    } catch (const std::exception& ex) {
      resp.ok = false;
      resp.error = ex.what();
    }
    plna::ipc::WriteFrame(cfd, plna::ipc::SerializeResponse(resp));
    plna::ipc::CloseFd(cfd);
  }
  plna::ipc::CloseFd(lfd);
  fs::remove(sock);
  return 0;
}

}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "camerad serve --root <sysroot>\n";
    return 2;
  }
  std::vector<std::string> args;
  for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
  try {
    if (std::string(argv[1]) == "serve") return CmdServe(args);
    std::cerr << "camerad serve --root <sysroot>\n";
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "camerad: " << ex.what() << "\n";
    return 1;
  }
}
