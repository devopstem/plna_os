#include <fcntl.h>
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cairo/cairo.h>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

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

plna::ipc::Response Handle(const plna::ipc::BackendRequest& req) {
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
          {"methods", {"status", "list_devices", "capture_still"}},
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
      auto req = plna::ipc::ParseBackendRequest(raw);
      const std::string secret = plna::ipc::DefaultIpcSecret();
      if (!plna::ipc::VerifyBackendGateway(req.id, req.package, req.method,
                                          req.gateway, secret)) {
        resp.ok = false;
        resp.id = req.id;
        resp.error = "DENIED: backend gateway (call via ipcd)";
      } else {
        resp = Handle(req);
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
