#include "wayland_shell.hpp"

#include <cairo/cairo.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wayland-client.h>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "comp_server.hpp"
#include "oobe.hpp"
#include "oobe_wl.hpp"
#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {
namespace {

struct Theme {
  std::string name = "glass_neon";
  double accent_r = 0.22, accent_g = 1.0, accent_b = 0.08;
  double bg_r = 0.027, bg_g = 0.039, bg_b = 0.059;
};

struct Service {
  std::string name;
  bool up = false;
};

struct Buffer {
  wl_buffer* buffer = nullptr;
  void* data = nullptr;
  size_t size = 0;
  int width = 0;
  int height = 0;
  int stride = 0;
  bool busy = false;
};

struct State {
  std::string root;
  Theme theme;
  KioskPolicy kiosk;
  bool daemon_online = false;
  std::vector<Service> services;
  std::vector<std::string> packages;

  wl_display* display = nullptr;
  wl_registry* registry = nullptr;
  wl_compositor* compositor = nullptr;
  wl_shm* shm = nullptr;
  xdg_wm_base* wm_base = nullptr;
  wl_surface* surface = nullptr;
  struct xdg_surface* xdg_surf = nullptr;
  struct xdg_toplevel* toplevel = nullptr;
  wl_callback* frame_cb = nullptr;

  Buffer buffers[2];
  int width = 960;
  int height = 640;
  bool running = true;
  bool configured = false;
  bool dirty = true;
  double pulse = 0.0;

  NestedCompositor* nested = nullptr;
  std::vector<NestedSurfaceView> nested_views;
  std::vector<pid_t> child_pids;
  bool blank_device = false;
  OobeUi oobe;
  ShellOptions opt;

  wl_seat* seat = nullptr;
  wl_pointer* pointer = nullptr;
  wl_keyboard* keyboard = nullptr;
  double pointer_x = 0;
  double pointer_y = 0;
};

Theme LoadTheme(const fs::path& root, const std::string& name) {
  Theme t;
  t.name = name;
  const auto p = root / "plna" / "themes" / (name + ".json");
  std::ifstream in(p);
  if (!in) return t;
  auto j = json::parse(in);
  t.name = j.value("name", name);
  return t;
}

KioskPolicy LoadKiosk(const fs::path& root, bool force) {
  KioskPolicy k;
  if (force) {
    k.enabled = true;
    k.mode = "kiosk";
    k.allow_install = false;
    k.allow_settings = false;
  }
  const auto p = root / "data" / "system" / "kiosk.json";
  if (!fs::exists(p)) return k;
  std::ifstream in(p);
  auto j = json::parse(in);
  k.mode = j.value("mode", k.mode);
  k.enabled = force || k.mode == "kiosk" || k.mode == "soft";
  k.launcher_package = j.value("launcher_package", "");
  k.allow_install = j.value("allow_install", !k.enabled);
  // Fail closed: only explicit JSON true enables settings. "admin_pin" ≠ allow.
  const auto settings = j.value("allow_settings", json(false));
  k.allow_settings = settings.is_boolean() && settings.get<bool>();
  return k;
}

void RefreshStatus(State& st) {
  st.services.clear();
  const auto ipc = fs::path(st.root) / "run" / "plna-ipc";
  for (const char* n :
       {"ipcd", "datad", "notifd", "netd", "camerad", "voiced", "bled", "mqttd",
        "iotd", "gpiod", "usbd", "powerd", "locd", "audiod", "inputd",
        "updated"}) {
    const bool up = fs::exists(ipc / (std::string(n) + ".sock"));
    st.services.push_back({n, up});
    if (std::string(n) == "voiced") st.daemon_online = up;
  }
  st.packages.clear();
  const auto reg = fs::path(st.root) / "data" / "system" / "packages";
  if (!fs::exists(reg)) return;
  for (const auto& e : fs::directory_iterator(reg)) {
    if (e.path().extension() != ".json") continue;
    std::ifstream in(e.path());
    auto m = json::parse(in);
    st.packages.push_back(m.value("package", "?") + "  v" +
                          m.value("version", "?"));
  }
}

void FreeBuffer(Buffer& b) {
  if (b.buffer) {
    wl_buffer_destroy(b.buffer);
    b.buffer = nullptr;
  }
  if (b.data && b.size) {
    ::munmap(b.data, b.size);
    b.data = nullptr;
    b.size = 0;
  }
  b.busy = false;
}

void BufferRelease(void* data, wl_buffer*) {
  auto* b = static_cast<Buffer*>(data);
  b->busy = false;
}
const wl_buffer_listener kBufferListener = {BufferRelease};

bool EnsureBuffer(State& st, Buffer& b) {
  const int stride = st.width * 4;
  const size_t size = static_cast<size_t>(stride) * static_cast<size_t>(st.height);
  if (b.buffer && b.width == st.width && b.height == st.height && b.data) {
    return true;
  }
  FreeBuffer(b);

  const int fd = ::memfd_create("plna-shell", MFD_CLOEXEC);
  if (fd < 0) {
    std::cerr << "plna-shell: memfd_create failed\n";
    return false;
  }
  if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
    ::close(fd);
    return false;
  }
  void* data = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (data == MAP_FAILED) {
    ::close(fd);
    return false;
  }

  wl_shm_pool* pool = wl_shm_create_pool(st.shm, fd, static_cast<int32_t>(size));
  ::close(fd);
  // XRGB is widely accepted; we still write opaque pixels via Cairo ARGB32.
  b.buffer = wl_shm_pool_create_buffer(pool, 0, st.width, st.height, stride,
                                       WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);
  wl_buffer_add_listener(b.buffer, &kBufferListener, &b);

  b.data = data;
  b.size = size;
  b.width = st.width;
  b.height = st.height;
  b.stride = stride;
  b.busy = false;
  return true;
}

Buffer* AcquireBuffer(State& st) {
  for (auto& b : st.buffers) {
    if (!b.busy && EnsureBuffer(st, b)) return &b;
  }
  // Both busy — reuse slot 0 after ensuring size (may hitch once).
  if (EnsureBuffer(st, st.buffers[0])) {
    st.buffers[0].busy = false;
    return &st.buffers[0];
  }
  return nullptr;
}

void Paint(State& st);
void FrameDone(void* data, wl_callback* cb, uint32_t);
const wl_callback_listener kFrameListener = {FrameDone};

void FrameDone(void* data, wl_callback* cb, uint32_t) {
  auto* st = static_cast<State*>(data);
  wl_callback_destroy(cb);
  st->frame_cb = nullptr;
  if (!st->running) return;
  st->pulse += 0.20;
  RefreshStatus(*st);
  if (st->nested) {
    st->nested->Poll();
    st->nested_views = st->nested->SnapshotViews();
  }
  Paint(*st);
}

void DrawGlassPanel(cairo_t* cr, double x, double y, double w, double h,
                    double alpha) {
  cairo_new_path(cr);
  const double r = 18.0;
  cairo_move_to(cr, x + r, y);
  cairo_line_to(cr, x + w - r, y);
  cairo_arc(cr, x + w - r, y + r, r, -M_PI / 2, 0);
  cairo_line_to(cr, x + w, y + h - r);
  cairo_arc(cr, x + w - r, y + h - r, r, 0, M_PI / 2);
  cairo_line_to(cr, x + r, y + h);
  cairo_arc(cr, x + r, y + h - r, r, M_PI / 2, M_PI);
  cairo_line_to(cr, x, y + r);
  cairo_arc(cr, x + r, y + r, r, M_PI, 3 * M_PI / 2);
  cairo_close_path(cr);
  cairo_set_source_rgba(cr, 0.12, 0.16, 0.22, alpha);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.45);
  cairo_set_line_width(cr, 1.5);
  cairo_stroke(cr);
}

void Paint(State& st) {
  if (st.width < 64 || st.height < 64) return;
  Buffer* buf = AcquireBuffer(st);
  if (!buf || !buf->data || !buf->buffer) {
    std::cerr << "plna-shell: no drawable buffer\n";
    return;
  }

  cairo_surface_t* csurf = cairo_image_surface_create_for_data(
      static_cast<unsigned char*>(buf->data), CAIRO_FORMAT_ARGB32, buf->width,
      buf->height, buf->stride);
  cairo_t* cr = cairo_create(csurf);

  // Opaque dark background (important for some compositors).
  cairo_set_operator(cr, CAIRO_OPERATOR_SOURCE);
  cairo_set_source_rgb(cr, st.theme.bg_r, st.theme.bg_g, st.theme.bg_b);
  cairo_paint(cr);
  cairo_set_operator(cr, CAIRO_OPERATOR_OVER);

  // Grid
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.08);
  cairo_set_line_width(cr, 1.0);
  for (int x = 0; x < st.width; x += 36) {
    cairo_move_to(cr, x, 0);
    cairo_line_to(cr, x, st.height);
  }
  for (int y = 0; y < st.height; y += 36) {
    cairo_move_to(cr, 0, y);
    cairo_line_to(cr, st.width, y);
  }
  cairo_stroke(cr);

  // Brand
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                         CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 48);
  cairo_set_source_rgb(cr, st.theme.accent_r, st.theme.accent_g,
                       st.theme.accent_b);
  cairo_move_to(cr, 48, 78);
  cairo_show_text(cr, "PLNA");

  cairo_set_source_rgb(cr, 0.92, 0.95, 0.98);
  cairo_set_font_size(cr, 30);
  cairo_move_to(cr, 185, 78);
  cairo_show_text(cr, "SHELL");

  cairo_set_font_size(cr, 15);
  cairo_set_source_rgb(cr, 0.75, 0.9, 0.75);
  cairo_move_to(cr, 48, 112);
  cairo_show_text(cr, "Security by devopstem  ·  glass_neon");

  if (st.blank_device) {
    DrawGlassPanel(cr, 48, 140, st.width - 96, st.height - 200, 0.88);
    cairo_set_source_rgb(cr, st.theme.accent_r, st.theme.accent_g,
                         st.theme.accent_b);
    cairo_set_font_size(cr, 26);
    cairo_move_to(cr, 72, 180);
    cairo_show_text(cr, "BLANK DEVICE · OOBE");
    cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
    cairo_set_font_size(cr, 14);
    cairo_move_to(cr, 72, 210);
    cairo_show_text(cr, st.oobe.status.c_str());
    if (st.oobe.step == OobeStep::Language) {
      cairo_rectangle(cr, 72, 230, 120, 44);
      cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.35);
      cairo_fill(cr);
      cairo_rectangle(cr, 220, 230, 120, 44);
      cairo_fill(cr);
      cairo_set_source_rgb(cr, 0.05, 0.1, 0.05);
      cairo_move_to(cr, 110, 258);
      cairo_show_text(cr, "EN");
      cairo_move_to(cr, 260, 258);
      cairo_show_text(cr, "RU");
    } else if (st.oobe.step == OobeStep::Network) {
      auto ssids = ListTrustedSsids(st.root);
      for (size_t i = 0; i < ssids.size(); ++i) {
        const double top = 230.0 + static_cast<double>(i) * 40.0;
        cairo_rectangle(cr, 72, top, 360, 36);
        cairo_set_source_rgba(cr, 0.22, 1.0, 0.08,
                              i == static_cast<size_t>(st.oobe.wifi_index) ? 0.45
                                                                          : 0.2);
        cairo_fill(cr);
        cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
        cairo_move_to(cr, 88, top + 24);
        cairo_show_text(cr, ssids[i].c_str());
      }
    } else if (st.oobe.step == OobeStep::Enroll) {
      cairo_rectangle(cr, 72, 280, 200, 44);
      cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.4);
      cairo_fill(cr);
      cairo_set_source_rgb(cr, 0.05, 0.1, 0.05);
      cairo_move_to(cr, 120, 308);
      cairo_show_text(cr, "APPLY");
    } else if (st.oobe.step == OobeStep::Pin) {
      const char* labels[12] = {"1", "2", "3", "4", "5", "6",
                                "7", "8", "9", "CLR", "0", "OK"};
      for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 3; ++col) {
          const double bx = 72 + col * 70;
          const double by = 230 + row * 50;
          cairo_rectangle(cr, bx, by, 60, 40);
          cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.3);
          cairo_fill(cr);
          cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
          cairo_move_to(cr, bx + 18, by + 26);
          cairo_show_text(cr, labels[row * 3 + col]);
        }
      }
      std::string masked(st.oobe.focus_path ? st.oobe.pin.size()
                                            : st.oobe.pin_confirm.size(),
                         '*');
      cairo_move_to(cr, 300, 250);
      cairo_show_text(cr, masked.c_str());
    }
  } else if (st.kiosk.enabled) {
    cairo_set_source_rgba(cr, 1.0, 0.35, 0.1, 0.9);
    cairo_rectangle(cr, 48, 122, 120, 22);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.05, 0.05, 0.05);
    cairo_set_font_size(cr, 13);
    cairo_move_to(cr, 58, 138);
    cairo_show_text(cr, st.kiosk.mode == "soft" ? "SOFT KIOSK" : "KIOSK");
    if (!st.kiosk.launcher_package.empty()) {
      cairo_set_source_rgb(cr, 0.85, 0.9, 0.85);
      cairo_move_to(cr, 180, 138);
      cairo_show_text(cr, st.kiosk.launcher_package.c_str());
    }
  }

  // System Daemon orb (voiced) — not an in-app widget
  const double orb_x = st.width - 90.0;
  const double orb_y = 70.0;
  const double orb_r = 18.0 + 5.0 * std::sin(st.pulse);
  const double glow = st.daemon_online ? 0.28 : 0.08;
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, glow);
  cairo_arc(cr, orb_x, orb_y, orb_r + 18, 0, 2 * M_PI);
  cairo_fill(cr);
  if (st.daemon_online) {
    cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  } else {
    cairo_set_source_rgb(cr, 0.35, 0.4, 0.35);
  }
  cairo_arc(cr, orb_x, orb_y, orb_r, 0, 2 * M_PI);
  cairo_fill(cr);
  cairo_set_font_size(cr, 11);
  cairo_set_source_rgb(cr, 0.85, 0.95, 0.85);
  cairo_move_to(cr, orb_x - 28, orb_y + orb_r + 16);
  cairo_show_text(cr, "DAEMON");

  DrawGlassPanel(cr, 40, 145, st.width - 80,
                 40.0 + 28.0 * static_cast<double>(st.services.size()), 0.55);
  cairo_set_source_rgb(cr, st.theme.accent_r, st.theme.accent_g,
                       st.theme.accent_b);
  cairo_set_font_size(cr, 20);
  cairo_move_to(cr, 64, 180);
  cairo_show_text(cr, "System services");

  double y = 220;
  cairo_set_font_size(cr, 17);
  for (const auto& s : st.services) {
    cairo_set_source_rgb(cr, s.up ? 0.22 : 1.0, s.up ? 1.0 : 0.25,
                         s.up ? 0.08 : 0.25);
    cairo_arc(cr, 74, y - 5, 7, 0, 2 * M_PI);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.92, 0.95, 0.98);
    cairo_move_to(cr, 96, y);
    cairo_show_text(cr, s.name.c_str());
    cairo_move_to(cr, 240, y);
    cairo_show_text(cr, s.up ? "online" : "offline");
    y += 28;
  }

  const double pkg_top =
      160.0 + 28.0 * static_cast<double>(st.services.size()) + 24.0;
  const double panel_h =
      std::max(140.0, static_cast<double>(st.height) - pkg_top - 40.0);
  DrawGlassPanel(cr, 40, pkg_top, st.width - 80, panel_h, 0.52);
  cairo_set_source_rgb(cr, st.theme.accent_r, st.theme.accent_g,
                       st.theme.accent_b);
  cairo_set_font_size(cr, 20);
  cairo_move_to(cr, 64, pkg_top + 35);
  cairo_show_text(cr, "Installed packages");
  y = pkg_top + 75;
  cairo_set_font_size(cr, 16);
  cairo_set_source_rgb(cr, 0.9, 0.94, 0.98);
  if (st.packages.empty()) {
    cairo_move_to(cr, 64, y);
    cairo_show_text(cr, "(none)");
  } else {
    for (const auto& p : st.packages) {
      cairo_move_to(cr, 64, y);
      cairo_show_text(cr, ("·  " + p).c_str());
      y += 30;
    }
  }

  // Nested app windows (own compositor clients)
  for (const auto& view : st.nested_views) {
    if (!view.has_content || view.pixels.empty() || view.width <= 0) continue;
    cairo_surface_t* app = cairo_image_surface_create_for_data(
        const_cast<unsigned char*>(view.pixels.data()), CAIRO_FORMAT_ARGB32,
        view.width, view.height, view.stride);
    // Neon window chrome
    DrawGlassPanel(cr, view.x - 8, view.y - 36,
                   view.width + 16, view.height + 48, 0.65);
    cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
    cairo_set_font_size(cr, 14);
    cairo_move_to(cr, view.x, view.y - 14);
    cairo_show_text(cr, view.title.empty() ? "app" : view.title.c_str());
    cairo_set_source_surface(cr, app, view.x, view.y);
    cairo_paint(cr);
    cairo_surface_destroy(app);
  }

  cairo_set_font_size(cr, 13);
  cairo_set_source_rgb(cr, 0.6, 0.7, 0.65);
  cairo_move_to(cr, 48, st.height - 24);
  if (st.kiosk.enabled && st.kiosk.mode == "kiosk") {
    cairo_show_text(cr, "KIOSK LOCKED  ·  admin pin required to exit");
  } else if (st.nested) {
    cairo_show_text(cr, "PLNA nested compositor  ·  close window to exit");
  } else {
    cairo_show_text(cr, "PLNA OS UI  ·  close window to exit");
  }

  cairo_surface_flush(csurf);
  cairo_destroy(cr);
  cairo_surface_destroy(csurf);

  // Force opaque alpha channel for XRGB compositors.
  {
    auto* px = static_cast<uint32_t*>(buf->data);
    const size_t n = buf->size / 4;
    for (size_t i = 0; i < n; ++i) px[i] |= 0xff000000u;
  }

  buf->busy = true;
  if (!st.frame_cb) {
    st.frame_cb = wl_surface_frame(st.surface);
    wl_callback_add_listener(st.frame_cb, &kFrameListener, &st);
  }
  wl_surface_attach(st.surface, buf->buffer, 0, 0);
  wl_surface_damage(st.surface, 0, 0, st.width, st.height);
  wl_surface_commit(st.surface);
  st.dirty = false;
}

void PointerEnter(void*, wl_pointer*, uint32_t, wl_surface*, wl_fixed_t,
                  wl_fixed_t) {}
void PointerLeave(void*, wl_pointer*, uint32_t, wl_surface*) {}
void PointerMotion(void* data, wl_pointer*, uint32_t, wl_fixed_t sx,
                   wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->pointer_x = wl_fixed_to_double(sx);
  st->pointer_y = wl_fixed_to_double(sy);
}
void PointerButton(void* data, wl_pointer*, uint32_t /*serial*/,
                   uint32_t /*time*/, uint32_t button, uint32_t state) {
  auto* st = static_cast<State*>(data);
  // BTN_LEFT = 0x110
  if (!st->blank_device || button != 0x110u ||
      state != WL_POINTER_BUTTON_STATE_PRESSED) {
    return;
  }
  if (OobeUiClick(&st->oobe, st->root, st->pointer_x, st->pointer_y,
                  st->opt.enroll_bin, st->opt.hub_pub, st->opt.hub_store,
                  st->opt.packaged_bin, st->opt.securityd_bin)) {
    st->dirty = true;
    if (st->oobe.done) st->blank_device = NeedsOobe(st->root);
  }
}
void PointerAxis(void*, wl_pointer*, uint32_t, uint32_t, wl_fixed_t) {}
void PointerFrame(void*, wl_pointer*) {}
void PointerAxisSource(void*, wl_pointer*, uint32_t) {}
void PointerAxisStop(void*, wl_pointer*, uint32_t, uint32_t) {}
void PointerAxisDiscrete(void*, wl_pointer*, uint32_t, int32_t) {}
const wl_pointer_listener kPointerListener = {
    .enter = PointerEnter,
    .leave = PointerLeave,
    .motion = PointerMotion,
    .button = PointerButton,
    .axis = PointerAxis,
    .frame = PointerFrame,
    .axis_source = PointerAxisSource,
    .axis_stop = PointerAxisStop,
    .axis_discrete = PointerAxisDiscrete,
};

void KeyboardKeymap(void*, wl_keyboard*, uint32_t, int32_t fd, uint32_t) {
  if (fd >= 0) ::close(fd);
}
void KeyboardEnter(void*, wl_keyboard*, uint32_t, wl_surface*, wl_array*) {}
void KeyboardLeave(void*, wl_keyboard*, uint32_t, wl_surface*) {}
void KeyboardKey(void* data, wl_keyboard*, uint32_t /*serial*/, uint32_t /*time*/,
                 uint32_t key, uint32_t state) {
  auto* st = static_cast<State*>(data);
  if (!st->blank_device || state != WL_KEYBOARD_KEY_STATE_PRESSED) return;
  // Wayland key = linux evdev keycode − 8; convert back for OobeUiKey.
  const uint32_t linux_code = key + 8;
  if (OobeUiKey(&st->oobe, st->root, linux_code, "", st->opt.enroll_bin,
                st->opt.hub_pub, st->opt.hub_store, st->opt.packaged_bin,
                st->opt.securityd_bin)) {
    st->dirty = true;
    if (st->oobe.done) st->blank_device = NeedsOobe(st->root);
  }
}
void KeyboardModifiers(void*, wl_keyboard*, uint32_t, uint32_t, uint32_t,
                       uint32_t, uint32_t) {}
void KeyboardRepeatInfo(void*, wl_keyboard*, int32_t, int32_t) {}
const wl_keyboard_listener kKeyboardListener = {
    KeyboardKeymap, KeyboardEnter,    KeyboardLeave,
    KeyboardKey,    KeyboardModifiers, KeyboardRepeatInfo};

void SeatCapabilities(void* data, wl_seat* seat, uint32_t caps) {
  auto* st = static_cast<State*>(data);
  if ((caps & WL_SEAT_CAPABILITY_POINTER) && !st->pointer) {
    st->pointer = wl_seat_get_pointer(seat);
    wl_pointer_add_listener(st->pointer, &kPointerListener, st);
  } else if (!(caps & WL_SEAT_CAPABILITY_POINTER) && st->pointer) {
    wl_pointer_release(st->pointer);
    st->pointer = nullptr;
  }
  if ((caps & WL_SEAT_CAPABILITY_KEYBOARD) && !st->keyboard) {
    st->keyboard = wl_seat_get_keyboard(seat);
    wl_keyboard_add_listener(st->keyboard, &kKeyboardListener, st);
  } else if (!(caps & WL_SEAT_CAPABILITY_KEYBOARD) && st->keyboard) {
    wl_keyboard_release(st->keyboard);
    st->keyboard = nullptr;
  }
}
void SeatName(void*, wl_seat*, const char*) {}
const wl_seat_listener kSeatListener = {SeatCapabilities, SeatName};

void RegistryGlobal(void* data, wl_registry* registry, uint32_t name,
                    const char* interface, uint32_t version) {
  auto* st = static_cast<State*>(data);
  if (std::strcmp(interface, wl_compositor_interface.name) == 0) {
    st->compositor = static_cast<wl_compositor*>(wl_registry_bind(
        registry, name, &wl_compositor_interface, version >= 4 ? 4 : version));
  } else if (std::strcmp(interface, wl_shm_interface.name) == 0) {
    st->shm = static_cast<wl_shm*>(
        wl_registry_bind(registry, name, &wl_shm_interface, 1));
  } else if (std::strcmp(interface, xdg_wm_base_interface.name) == 0) {
    st->wm_base = static_cast<xdg_wm_base*>(
        wl_registry_bind(registry, name, &xdg_wm_base_interface,
                         version >= 2 ? 2 : 1));
  } else if (std::strcmp(interface, wl_seat_interface.name) == 0) {
    st->seat = static_cast<wl_seat*>(
        wl_registry_bind(registry, name, &wl_seat_interface,
                         version >= 5 ? 5 : version));
    wl_seat_add_listener(st->seat, &kSeatListener, st);
  }
}
void RegistryRemove(void*, wl_registry*, uint32_t) {}
const wl_registry_listener kRegistryListener = {RegistryGlobal, RegistryRemove};

void XdgWmBasePing(void*, xdg_wm_base* wm, uint32_t serial) {
  xdg_wm_base_pong(wm, serial);
}
const xdg_wm_base_listener kWmListener = {XdgWmBasePing};

void XdgSurfaceConfigure(void* data, xdg_surface* xdg_surface, uint32_t serial) {
  auto* st = static_cast<State*>(data);
  xdg_surface_ack_configure(xdg_surface, serial);
  const bool first = !st->configured;
  st->configured = true;
  st->dirty = true;
  RefreshStatus(*st);
  Paint(*st);
  (void)first;
}
const xdg_surface_listener kXdgSurfaceListener = {XdgSurfaceConfigure};

void ToplevelConfigure(void* data, xdg_toplevel*, int32_t w, int32_t h,
                       wl_array*) {
  auto* st = static_cast<State*>(data);
  if (w > 0) st->width = w;
  if (h > 0) st->height = h;
  st->dirty = true;
}
void ToplevelClose(void* data, xdg_toplevel*) {
  static_cast<State*>(data)->running = false;
}
void ToplevelConfigureBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void ToplevelWmCapabilities(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kToplevelListener = {
    ToplevelConfigure, ToplevelClose, ToplevelConfigureBounds,
    ToplevelWmCapabilities};

}  // namespace

pid_t LaunchOnNested(const std::string& bin, const std::string& socket) {
  const pid_t pid = ::fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    ::setenv("WAYLAND_DISPLAY", socket.c_str(), 1);
    // Keep XDG_RUNTIME_DIR so the nested socket is found.
    ::execl(bin.c_str(), bin.c_str(), static_cast<char*>(nullptr));
    std::cerr << "plna-shell: exec failed: " << bin << "\n";
    _exit(127);
  }
  return pid;
}

int RunWaylandShell(const ShellOptions& opt) {
  State st;
  st.root = opt.root;
  st.opt = opt;
  st.theme = LoadTheme(opt.root, opt.theme);
  st.kiosk = LoadKiosk(opt.root, opt.kiosk);
  st.blank_device = NeedsOobe(opt.root);
  if (st.blank_device) OobeUiInit(&st.oobe, st.root);
  RefreshStatus(st);

  NestedCompositor nested;
  if (opt.nested) {
    std::string err;
    if (!nested.Start(opt.nested_socket, err)) {
      std::cerr << "plna-shell: nested compositor failed: " << err << "\n";
      return 1;
    }
    st.nested = &nested;
  }

  // Host display must not be the nested socket.
  // If WAYLAND_DISPLAY already points to plna-*, fall back to wayland-0.
  if (const char* cur = std::getenv("WAYLAND_DISPLAY")) {
    if (std::string(cur).find("plna") != std::string::npos) {
      ::setenv("WAYLAND_DISPLAY", "wayland-0", 1);
    }
  }

  st.display = wl_display_connect(nullptr);
  if (!st.display) {
    std::cerr << "plna-shell: no host Wayland display\n";
    return 1;
  }

  st.registry = wl_display_get_registry(st.display);
  wl_registry_add_listener(st.registry, &kRegistryListener, &st);
  wl_display_roundtrip(st.display);

  if (!st.compositor || !st.shm || !st.wm_base) {
    std::cerr << "plna-shell: missing compositor/shm/xdg_wm_base\n";
    wl_display_disconnect(st.display);
    return 1;
  }

  xdg_wm_base_add_listener(st.wm_base, &kWmListener, &st);
  st.surface = wl_compositor_create_surface(st.compositor);
  st.xdg_surf = xdg_wm_base_get_xdg_surface(st.wm_base, st.surface);
  xdg_surface_add_listener(st.xdg_surf, &kXdgSurfaceListener, &st);
  st.toplevel = xdg_surface_get_toplevel(st.xdg_surf);
  xdg_toplevel_add_listener(st.toplevel, &kToplevelListener, &st);
  xdg_toplevel_set_title(st.toplevel, "PLNA Shell");
  xdg_toplevel_set_app_id(st.toplevel, "os.plna.shell");
  xdg_toplevel_set_min_size(st.toplevel, 800, 560);
  wl_surface_commit(st.surface);

  for (const auto& app : opt.launch) {
    const pid_t pid = LaunchOnNested(app, opt.nested_socket);
    if (pid > 0) {
      st.child_pids.push_back(pid);
      std::cout << "plna-shell: launched " << app << " pid=" << pid
                << " on " << opt.nested_socket << "\n";
    }
  }

  // Enrolled kiosk: auto-exec resolved launcher_package (fail closed on escape).
  if (!st.blank_device && st.kiosk.enabled && opt.nested &&
      !st.kiosk.launcher_package.empty() && opt.launch.empty()) {
    std::string bin;
    std::string err;
    if (ResolveLauncherBinary(st.root, st.kiosk.launcher_package, &bin, &err)) {
      const pid_t pid = LaunchOnNested(bin, opt.nested_socket);
      if (pid > 0) {
        st.child_pids.push_back(pid);
        std::cout << "plna-shell: kiosk launcher " << st.kiosk.launcher_package
                  << " -> " << bin << " pid=" << pid << "\n";
      }
    } else {
      std::cerr << "plna-shell: launcher not started: " << err << "\n";
    }
  }

  std::cout << "plna-shell: host window open"
            << (opt.nested ? " + nested compositor\n" : "\n");

  const int host_fd = wl_display_get_fd(st.display);
  const int nest_fd = st.nested ? st.nested->GetFd() : -1;

  while (st.running) {
    if (st.nested) {
      st.nested->Poll();
      st.nested_views = st.nested->SnapshotViews();
    }

    while (wl_display_prepare_read(st.display) != 0) {
      if (wl_display_dispatch_pending(st.display) == -1) {
        st.running = false;
        break;
      }
    }
    if (wl_display_flush(st.display) < 0) break;

    pollfd pfds[2];
    int nfds = 0;
    pfds[nfds++] = pollfd{host_fd, POLLIN, 0};
    if (nest_fd >= 0) pfds[nfds++] = pollfd{nest_fd, POLLIN, 0};

    const int pr = ::poll(pfds, nfds, 16);
    if (pr < 0) break;

    if (pfds[0].revents & POLLIN) {
      wl_display_read_events(st.display);
      if (wl_display_dispatch_pending(st.display) == -1) break;
    } else {
      wl_display_cancel_read(st.display);
    }
    if (nest_fd >= 0 && nfds > 1 && (pfds[1].revents & POLLIN)) {
      st.nested->Poll();
    }

    // Reap exited apps
    for (auto it = st.child_pids.begin(); it != st.child_pids.end();) {
      int status = 0;
      const pid_t r = ::waitpid(*it, &status, WNOHANG);
      if (r > 0) it = st.child_pids.erase(it);
      else ++it;
    }
  }

  for (pid_t p : st.child_pids) {
    ::kill(p, SIGTERM);
  }

  if (st.frame_cb) wl_callback_destroy(st.frame_cb);
  FreeBuffer(st.buffers[0]);
  FreeBuffer(st.buffers[1]);
  if (st.toplevel) xdg_toplevel_destroy(st.toplevel);
  if (st.xdg_surf) xdg_surface_destroy(st.xdg_surf);
  if (st.surface) wl_surface_destroy(st.surface);
  wl_display_disconnect(st.display);
  if (st.nested) st.nested->Stop();
  return 0;
}

}
