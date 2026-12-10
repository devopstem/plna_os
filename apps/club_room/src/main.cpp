#include <algorithm>
#include <cairo/cairo.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

#include <nlohmann/json.hpp>

#include "plna/sdk/client.hpp"

#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

constexpr int kWindowW = 640;
constexpr int kWindowH = 400;
// glass_neon accent #39FF14 on #070A0F
constexpr double kNeonR = 57.0 / 255.0;
constexpr double kNeonG = 1.0;
constexpr double kNeonB = 20.0 / 255.0;
constexpr double kBgR = 7.0 / 255.0;
constexpr double kBgG = 10.0 / 255.0;
constexpr double kBgB = 15.0 / 255.0;

constexpr const char kDatad[] = "plna.service.datad/v1";
constexpr const char kPermRead[] = "plna.permission.SESSION_READ";
constexpr const char kPermWrite[] = "plna.permission.SESSION_WRITE";

struct Options {
  std::string root = "sysroot";
  std::string token;
  std::string scope;
  std::string seat = "pc-1";
  std::string action = "get";  // get | start | stop
  int ttl_sec = 0;
  bool headless = false;
  bool help = false;
  bool ui_smoke = false;
  bool ui_seconds_set = false;
  int ui_seconds = 0;
};

struct SessionView {
  std::string scope;
  std::string seat_id;
  bool active = false;
  int remaining_sec = 0;
  std::string error;
  nlohmann::json raw = nlohmann::json::object();
};

struct App {
  wl_display* display = nullptr;
  wl_registry* registry = nullptr;
  wl_compositor* compositor = nullptr;
  wl_shm* shm = nullptr;
  xdg_wm_base* wm = nullptr;
  wl_surface* surface = nullptr;
  xdg_surface* xdg = nullptr;
  xdg_toplevel* top = nullptr;
  wl_buffer* buffer = nullptr;
  void* pixels = nullptr;
  size_t pixels_size = 0;
  int buf_w = 0;
  int buf_h = 0;
  int width = kWindowW;
  int height = kWindowH;
  bool running = true;
  bool configured = false;
  bool painted_once = false;
  const SessionView* view = nullptr;
};

void PrintHelp() {
  std::cout << "club-room — PLNA Game Club room terminal (Security by devopstem)\n"
            << "\n"
            << "Usage: club-room [options]\n"
            << "\n"
            << "  --root PATH       Sysroot (default: sysroot)\n"
            << "  --token TOKEN     Capability token (or PLNA_CAP_TOKEN)\n"
            << "  --scope ID        Room / site scope (required for session calls)\n"
            << "  --seat ID         Seat id (default: pc-1)\n"
            << "  --action NAME     get|start|stop (default: get; headless)\n"
            << "  --ttl-sec N       Optional TTL for --action start\n"
            << "  --headless        Session call only, no Wayland window\n"
            << "  --ui-seconds N    Close the window after N seconds\n"
            << "  --ui-smoke        Close the window after 5 seconds\n"
            << "  --help            Show this help\n"
            << "\n"
            << "Calls datad session.pc.* via plna::sdk::Client (Zero Trust IPC).\n"
            << "PLNA_HEADLESS=1 is the same as --headless.\n";
}

bool ParseArgs(int argc, char** argv, Options* opt) {
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--help" || a == "-h") {
      opt->help = true;
    } else if (a == "--headless") {
      opt->headless = true;
    } else if (a == "--ui-smoke") {
      opt->ui_smoke = true;
    } else if (a == "--ui-seconds") {
      if (i + 1 >= argc) {
        std::cerr << "club-room: --ui-seconds needs a number\n";
        return false;
      }
      opt->ui_seconds_set = true;
      opt->ui_seconds = std::atoi(argv[++i]);
      if (opt->ui_seconds < 0) {
        std::cerr << "club-room: --ui-seconds must be >= 0\n";
        return false;
      }
    } else if (a == "--root" && i + 1 < argc) {
      opt->root = argv[++i];
    } else if (a == "--token" && i + 1 < argc) {
      opt->token = argv[++i];
    } else if (a == "--scope" && i + 1 < argc) {
      opt->scope = argv[++i];
    } else if (a == "--seat" && i + 1 < argc) {
      opt->seat = argv[++i];
    } else if (a == "--action" && i + 1 < argc) {
      opt->action = argv[++i];
    } else if (a == "--ttl-sec" && i + 1 < argc) {
      opt->ttl_sec = std::atoi(argv[++i]);
      if (opt->ttl_sec < 0) {
        std::cerr << "club-room: --ttl-sec must be >= 0\n";
        return false;
      }
    } else {
      std::cerr << "club-room: unknown arg: " << a << "\n";
      return false;
    }
  }
  if (opt->token.empty()) {
    if (const char* env = std::getenv("PLNA_CAP_TOKEN"))
      opt->token = env;
  }
  if (opt->scope.empty()) {
    if (const char* env = std::getenv("PLNA_SCOPE"))
      opt->scope = env;
  }
  if (opt->action != "get" && opt->action != "start" && opt->action != "stop") {
    std::cerr << "club-room: --action must be get|start|stop\n";
    return false;
  }
  return true;
}

bool EnvHeadless() {
  const char* env = std::getenv("PLNA_HEADLESS");
  return env != nullptr && env[0] != '\0' && env[0] != '0';
}

int UiLifeSeconds(const Options& opt) {
  if (opt.ui_seconds_set)
    return opt.ui_seconds;
  if (const char* env = std::getenv("PLNA_UI_SMOKE_SEC")) {
    if (env[0] != '\0')
      return std::max(0, std::atoi(env));
  }
  if (opt.ui_smoke)
    return 5;
  return 8;
}

void ApplySessionBody(const nlohmann::json& body, SessionView* view) {
  view->raw = body;
  if (body.contains("scope") && body["scope"].is_string()) {
    view->scope = body["scope"].get<std::string>();
  }
  if (body.contains("seat_id") && body["seat_id"].is_string()) {
    view->seat_id = body["seat_id"].get<std::string>();
  } else if (body.contains("seat") && body["seat"].is_string()) {
    view->seat_id = body["seat"].get<std::string>();
  }
  if (body.contains("active") && body["active"].is_boolean()) {
    view->active = body["active"].get<bool>();
  } else if (body.contains("running") && body["running"].is_boolean()) {
    view->active = body["running"].get<bool>();
  }
  if (body.contains("remaining_sec") && body["remaining_sec"].is_number_integer()) {
    view->remaining_sec = body["remaining_sec"].get<int>();
  } else if (body.contains("ttl_remaining") && body["ttl_remaining"].is_number_integer()) {
    view->remaining_sec = body["ttl_remaining"].get<int>();
  }
}

int RunSessionAction(plna::sdk::Client& client, const Options& opt, SessionView* view) {
  view->scope = opt.scope;
  view->seat_id = opt.seat;

  nlohmann::json body = {{"scope", opt.scope}, {"seat_id", opt.seat}};
  const char* method = "session.pc.get";
  const char* need_perm = kPermRead;

  if (opt.action == "start") {
    method = "session.pc.start";
    need_perm = kPermWrite;
    if (opt.ttl_sec > 0)
      body["ttl_sec"] = opt.ttl_sec;
  } else if (opt.action == "stop") {
    method = "session.pc.stop";
    need_perm = kPermWrite;
  }

  auto res = client.Call(kDatad, method, need_perm, body);
  if (!res.ok) {
    view->error = res.error.empty() ? "call failed" : res.error;
    std::cerr << "club-room: " << method << " failed: " << view->error << "\n";
    nlohmann::json out = {
        {"ok", false},
        {"action", opt.action},
        {"method", method},
        {"scope", opt.scope},
        {"seat_id", opt.seat},
        {"error", view->error},
    };
    std::cout << out.dump() << "\n";
    return 1;
  }

  ApplySessionBody(res.body, view);
  if (view->scope.empty())
    view->scope = opt.scope;
  if (view->seat_id.empty())
    view->seat_id = opt.seat;

  nlohmann::json out = {
      {"ok", true},
      {"action", opt.action},
      {"method", method},
      {"scope", view->scope},
      {"seat_id", view->seat_id},
      {"active", view->active},
      {"remaining_sec", view->remaining_sec},
      {"body", res.body},
  };
  std::cout << out.dump() << "\n";
  return 0;
}

bool EnsureBuffer(App& a) {
  if (a.width < 64 || a.height < 64)
    return false;
  if (a.buffer && a.pixels && a.buf_w == a.width && a.buf_h == a.height)
    return true;

  if (a.buffer) {
    wl_buffer_destroy(a.buffer);
    a.buffer = nullptr;
  }
  if (a.pixels && a.pixels_size) {
    ::munmap(a.pixels, a.pixels_size);
    a.pixels = nullptr;
    a.pixels_size = 0;
  }

  const int stride = a.width * 4;
  const size_t size = static_cast<size_t>(stride) * static_cast<size_t>(a.height);
  const int fd = ::memfd_create("club-room", MFD_CLOEXEC);
  if (fd < 0) {
    std::cerr << "club-room: memfd_create failed\n";
    return false;
  }
  if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
    ::close(fd);
    std::cerr << "club-room: ftruncate failed\n";
    return false;
  }
  void* data = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (data == MAP_FAILED) {
    ::close(fd);
    std::cerr << "club-room: mmap failed\n";
    return false;
  }

  wl_shm_pool* pool = wl_shm_create_pool(a.shm, fd, static_cast<int32_t>(size));
  ::close(fd);
  a.buffer = wl_shm_pool_create_buffer(pool, 0, a.width, a.height, stride, WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);
  a.pixels = data;
  a.pixels_size = size;
  a.buf_w = a.width;
  a.buf_h = a.height;
  return a.buffer != nullptr;
}

void Paint(App& a) {
  if (!a.view || !EnsureBuffer(a))
    return;
  const SessionView& view = *a.view;

  cairo_surface_t* cs = cairo_image_surface_create_for_data(
      static_cast<unsigned char*>(a.pixels), CAIRO_FORMAT_ARGB32, a.width, a.height, a.width * 4);
  cairo_t* cr = cairo_create(cs);

  cairo_set_operator(cr, CAIRO_OPERATOR_SOURCE);
  cairo_set_source_rgb(cr, kBgR, kBgG, kBgB);
  cairo_paint(cr);
  cairo_set_operator(cr, CAIRO_OPERATOR_OVER);

  const double margin = 24.0;
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 28.0);
  cairo_set_source_rgb(cr, kNeonR, kNeonG, kNeonB);
  cairo_move_to(cr, margin, 48.0);
  cairo_show_text(cr, "PLNA");

  cairo_set_source_rgb(cr, 0.93, 0.96, 0.98);
  cairo_set_font_size(cr, 22.0);
  cairo_move_to(cr, margin + 90.0, 48.0);
  cairo_show_text(cr, "Club Room");

  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
  cairo_set_font_size(cr, 13.0);
  cairo_set_source_rgb(cr, 0.72, 0.90, 0.74);
  cairo_move_to(cr, margin, 72.0);
  cairo_show_text(cr, "Security by devopstem  ·  com.plna.club.room");

  auto row = [&](double y, const char* key, const std::string& val) {
    cairo_set_source_rgb(cr, 0.55, 0.78, 0.62);
    cairo_move_to(cr, margin, y);
    cairo_show_text(cr, key);
    cairo_set_source_rgb(cr, 0.93, 0.96, 0.94);
    cairo_move_to(cr, margin + 140.0, y);
    cairo_show_text(cr, val.c_str());
  };

  cairo_set_font_size(cr, 16.0);
  row(120.0, "scope", view.scope.empty() ? "-" : view.scope);
  row(150.0, "seat", view.seat_id.empty() ? "-" : view.seat_id);
  row(180.0, "active", view.active ? "yes" : "no");
  row(210.0, "remaining", std::to_string(view.remaining_sec) + "s");
  if (!view.error.empty()) {
    cairo_set_source_rgb(cr, 0.95, 0.45, 0.40);
    cairo_move_to(cr, margin, 250.0);
    cairo_show_text(cr, ("error: " + view.error).c_str());
  }

  cairo_surface_flush(cs);
  cairo_destroy(cr);
  cairo_surface_destroy(cs);

  auto* px = static_cast<std::uint32_t*>(a.pixels);
  const int count = a.width * a.height;
  for (int i = 0; i < count; ++i)
    px[i] |= 0xff000000u;

  wl_surface_attach(a.surface, a.buffer, 0, 0);
  wl_surface_damage(a.surface, 0, 0, a.width, a.height);
  wl_surface_commit(a.surface);
  if (!a.painted_once) {
    a.painted_once = true;
    std::cout << "club-room: painted " << a.width << "x" << a.height << "\n";
  }
}

void RegistryGlobal(void* data, wl_registry* reg, uint32_t name, const char* iface, uint32_t ver) {
  auto* a = static_cast<App*>(data);
  (void)ver;
  if (std::strcmp(iface, "wl_compositor") == 0) {
    a->compositor =
        static_cast<wl_compositor*>(wl_registry_bind(reg, name, &wl_compositor_interface, 4));
  } else if (std::strcmp(iface, "wl_shm") == 0) {
    a->shm = static_cast<wl_shm*>(wl_registry_bind(reg, name, &wl_shm_interface, 1));
  } else if (std::strcmp(iface, "xdg_wm_base") == 0) {
    a->wm = static_cast<xdg_wm_base*>(wl_registry_bind(reg, name, &xdg_wm_base_interface, 1));
  }
}
void RegistryRemove(void*, wl_registry*, uint32_t) {}
const wl_registry_listener kReg = {RegistryGlobal, RegistryRemove};

void WmPing(void*, xdg_wm_base* wm, uint32_t serial) {
  xdg_wm_base_pong(wm, serial);
}
const xdg_wm_base_listener kWm = {WmPing};

void XdgConfigure(void* data, xdg_surface* xdg, uint32_t serial) {
  auto* a = static_cast<App*>(data);
  xdg_surface_ack_configure(xdg, serial);
  a->configured = true;
  Paint(*a);
}
const xdg_surface_listener kXdg = {XdgConfigure};

void TopConfigure(void* data, xdg_toplevel*, int32_t w, int32_t h, wl_array*) {
  auto* a = static_cast<App*>(data);
  if (w > 0 && w <= 4096)
    a->width = w;
  if (h > 0 && h <= 4096)
    a->height = h;
}
void TopClose(void* data, xdg_toplevel*) {
  static_cast<App*>(data)->running = false;
}
void TopBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void TopCaps(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kTop = {TopConfigure, TopClose, TopBounds, TopCaps};

void MaybeCreateWindow(App& a) {
  if (a.surface || !a.compositor || !a.shm || !a.wm)
    return;
  xdg_wm_base_add_listener(a.wm, &kWm, &a);
  a.surface = wl_compositor_create_surface(a.compositor);
  a.xdg = xdg_wm_base_get_xdg_surface(a.wm, a.surface);
  xdg_surface_add_listener(a.xdg, &kXdg, &a);
  a.top = xdg_surface_get_toplevel(a.xdg);
  xdg_toplevel_add_listener(a.top, &kTop, &a);
  xdg_toplevel_set_title(a.top, "PLNA Club Room");
  xdg_toplevel_set_app_id(a.top, "com.plna.club.room");
  wl_surface_commit(a.surface);
}

void DestroyApp(App& a) {
  if (a.buffer)
    wl_buffer_destroy(a.buffer);
  a.buffer = nullptr;
  if (a.pixels && a.pixels_size)
    ::munmap(a.pixels, a.pixels_size);
  a.pixels = nullptr;
  a.pixels_size = 0;
  if (a.display) {
    wl_display_flush(a.display);
    wl_display_disconnect(a.display);
  }
  a.display = nullptr;
}

int RunUi(const SessionView& view, int seconds) {
  App app;
  app.view = &view;
  app.display = wl_display_connect(nullptr);
  if (!app.display) {
    const char* name = std::getenv("WAYLAND_DISPLAY");
    std::cerr << "club-room: cannot connect Wayland (" << (name ? name : "unset") << ")\n";
    return 1;
  }

  const char* name = std::getenv("WAYLAND_DISPLAY");
  std::cout << "club-room: wayland " << (name ? name : "") << " window " << app.width << "x"
            << app.height << " for " << seconds << "s\n";

  app.registry = wl_display_get_registry(app.display);
  wl_registry_add_listener(app.registry, &kReg, &app);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
  bool failed = false;

  while (app.running && !failed) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline)
      break;
    const auto remain_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int timeout_ms =
        static_cast<int>(std::min<std::int64_t>(std::max<std::int64_t>(remain_ms, 0), 600000));

    while (wl_display_prepare_read(app.display) != 0) {
      if (wl_display_dispatch_pending(app.display) == -1) {
        failed = true;
        break;
      }
    }
    if (failed)
      break;

    MaybeCreateWindow(app);
    if (wl_display_flush(app.display) == -1 && errno != EAGAIN) {
      wl_display_cancel_read(app.display);
      failed = true;
      break;
    }

    pollfd pfd{};
    pfd.fd = wl_display_get_fd(app.display);
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr > 0) {
      if (wl_display_read_events(app.display) == -1 ||
          wl_display_dispatch_pending(app.display) == -1) {
        failed = true;
        break;
      }
    } else if (pr == 0) {
      wl_display_cancel_read(app.display);
    } else {
      wl_display_cancel_read(app.display);
      if (errno != EINTR) {
        failed = true;
        break;
      }
    }
  }

  const int rc = failed ? 1 : 0;
  DestroyApp(app);
  return rc;
}

}  // namespace

// com.plna.club.room — Game Club room terminal (session.pc.* via datad).
int main(int argc, char** argv) {
  Options opt;
  if (!ParseArgs(argc, argv, &opt))
    return 2;
  if (opt.help) {
    PrintHelp();
    return 0;
  }
  if (opt.token.empty()) {
    std::cerr << "club-room: needs --token or PLNA_CAP_TOKEN\n";
    return 2;
  }
  if (opt.scope.empty()) {
    std::cerr << "club-room: needs --scope or PLNA_SCOPE\n";
    return 2;
  }

  plna::sdk::Client client(opt.root, opt.token);
  std::cout << "club-room plna-sdk " << plna::sdk::Client::Version() << "\n";

  SessionView view;
  const int session_rc = RunSessionAction(client, opt, &view);

  const char* wl = std::getenv("WAYLAND_DISPLAY");
  const bool have_wl = wl != nullptr && wl[0] != '\0';
  const bool headless = opt.headless || EnvHeadless();
  if (headless || !have_wl) {
    if (!headless && !have_wl) {
      std::cout << "no WAYLAND_DISPLAY — headless\n";
    }
    return session_rc;
  }

  // UI can still show last status even if the broker call failed.
  const int ui_rc = RunUi(view, UiLifeSeconds(opt));
  return session_rc != 0 ? session_rc : ui_rc;
}
