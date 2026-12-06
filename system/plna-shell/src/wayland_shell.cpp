#include "wayland_shell.hpp"

#include <cairo/cairo.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wayland-client.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <ctime>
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
#include "hub_claim.hpp"
#include "recovery_qr.hpp"
#include "hub_oobe_wl.hpp"
#include "hub_home_wl.hpp"
#include "keyboard_xkb.hpp"
#include "setup.hpp"
#include "setup_wl.hpp"
#include "xdg-shell-client-protocol.h"

#include "plna/harden/owner_pin.hpp"

#include <xkbcommon/xkbcommon.h>
#include <xkbcommon/xkbcommon-keysyms.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace plna::shell {

bool WaylandSocketForAppIpc(const std::string& root,
                            const std::string& wayland_socket);
pid_t LaunchKioskPackage(const std::string& root, const std::string& package,
                         const std::string& wayland_socket);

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
  std::string nest_display;
  std::vector<NestedSurfaceView> nested_views;
  std::vector<pid_t> child_pids;
  pid_t store_pid = -1;  // com.plna.hub.dashboard child (running-dot)
  int wifi_poll = 0;
  bool blank_device = false;
  bool hub_claim = false;  // PC site.hub only — never terminal/tablet
  OobeUi oobe;
  HubOobeUi hub_oobe;
  HubHomeUi hub_home;
  SetupUi setup;
  UiPrefs prefs;
  ShellOptions opt;

  wl_seat* seat = nullptr;
  wl_pointer* pointer = nullptr;
  wl_keyboard* keyboard = nullptr;
  double pointer_x = 0;
  double pointer_y = 0;
  bool shift_down = false;   // Left/Right Shift key events (legacy fallback)
  bool shift_mod = false;    // compositor modifier mask (BT keyboards)
  bool ctrl_down = false;
  bool caps_lock = false;
  XkbInput xkb;

  bool ShiftHeld() const { return shift_down || shift_mod; }
};

bool ParseHexRgb(const std::string& hex, double* r, double* g, double* b) {
  if (!r || !g || !b) return false;
  std::string h = hex;
  if (!h.empty() && h[0] == '#') h = h.substr(1);
  if (h.size() != 6) return false;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  int v[6];
  for (int i = 0; i < 6; ++i) {
    v[i] = nibble(h[static_cast<size_t>(i)]);
    if (v[i] < 0) return false;
  }
  *r = (v[0] * 16 + v[1]) / 255.0;
  *g = (v[2] * 16 + v[3]) / 255.0;
  *b = (v[4] * 16 + v[5]) / 255.0;
  return true;
}

Theme LoadTheme(const fs::path& root, const std::string& name) {
  Theme t;
  t.name = name;
  const auto p = root / "plna" / "themes" / (name + ".json");
  std::ifstream in(p);
  if (!in) return t;
  try {
    auto j = json::parse(in);
    t.name = j.value("name", name);
    double r, g, b;
    if (j.contains("accent") && j["accent"].is_string() &&
        ParseHexRgb(j["accent"].get<std::string>(), &r, &g, &b)) {
      t.accent_r = r;
      t.accent_g = g;
      t.accent_b = b;
    }
    if (j.contains("background") && j["background"].is_string() &&
        ParseHexRgb(j["background"].get<std::string>(), &r, &g, &b)) {
      t.bg_r = r;
      t.bg_g = g;
      t.bg_b = b;
    }
  } catch (...) {
  }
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
  try {
    std::ifstream in(p);
    auto j = json::parse(in);
    k.mode = j.value("mode", k.mode);
    k.enabled = force || k.mode == "kiosk" || k.mode == "soft";
    k.launcher_package = j.value("launcher_package", "");
    k.allow_install = j.value("allow_install", !k.enabled);
    // Fail closed: only explicit JSON true enables settings.
    const auto settings = j.value("allow_settings", json(false));
    k.allow_settings = settings.is_boolean() && settings.get<bool>();
    k.settings_gate = j.value("settings_gate", "");
  } catch (...) {
    // Corrupt policy → stay locked (force/defaults already applied).
    k.allow_settings = false;
    if (force) k.enabled = true;
  }
  return k;
}

// After Factory Reset: leave Home/Settings and restart Hub OOBE (fail closed).
bool ApplyFactoryReclaim(State* st) {
  if (!st || !st->setup.reclaim_hub) return false;
  st->setup.reclaim_hub = false;
  SetupUiClose(&st->setup);
  st->hub_home = HubHomeUi{};
  st->hub_claim = NeedsHubClaim(st->root);
  st->blank_device = st->hub_claim || NeedsTerminalOobe(st->root);
  if (st->hub_claim) {
    HubOobeUiInit(&st->hub_oobe, st->root);
    st->hub_oobe.seed_packages_dir = st->opt.seed_packages_dir;
    st->hub_oobe.packaged_bin = st->opt.packaged_bin;
  }
  st->prefs = LoadUiPrefs(st->root);
  st->theme = LoadTheme(st->root, st->prefs.theme);
  st->kiosk = LoadKiosk(st->root, st->opt.kiosk);
  return true;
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
  if (st->hub_claim && st->hub_oobe.open) {
    if (HubOobeUiTick(&st->hub_oobe)) {
      if (st->hub_oobe.done) {
        st->blank_device = NeedsOobe(st->root);
        st->hub_claim = NeedsHubClaim(st->root);
        st->kiosk = LoadKiosk(st->root, st->opt.kiosk);
        st->prefs = LoadUiPrefs(st->root);
        if (IsHubPcBoard(st->root) && !st->hub_claim) {
          HubHomeUiInit(&st->hub_home, st->root);
        }
      }
      st->dirty = true;
    }
  }
  if (st->hub_home.active && HubHomeUiTick(&st->hub_home)) {
    st->dirty = true;
  }
  if (st->hub_home.active && !st->setup.open) {
    // ~2s at 16ms poll — live netd status for top bar (not preferred_ssid).
    if (++st->wifi_poll >= 120) {
      st->wifi_poll = 0;
      const std::string prev = st->hub_home.wifi_line;
      HubHomeUiRefreshNet(&st->hub_home, st->root);
      if (st->hub_home.wifi_line != prev) st->dirty = true;
    }
  }
  RefreshStatus(*st);
  if (st->nested) {
    st->nested->Poll();
    st->nested_views = st->nested->SnapshotViews();
  }
  Paint(*st);
}

void RoundedRectPath(cairo_t* cr, double x, double y, double w, double h,
                     double r) {
  cairo_new_path(cr);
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
}

void DrawGlassPanel(cairo_t* cr, double x, double y, double w, double h,
                    double alpha) {
  RoundedRectPath(cr, x, y, w, h, 18.0);
  cairo_set_source_rgba(cr, 0.12, 0.16, 0.22, alpha);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.45);
  cairo_set_line_width(cr, 1.5);
  cairo_stroke(cr);
}

// glass_neon chip — same accent language as Daemon orb / F2 setup.
void DrawGlassChip(cairo_t* cr, double x, double y, double w, double h,
                   double ar, double ag, double ab, bool lit,
                   const char* label) {
  RoundedRectPath(cr, x, y, w, h, 12.0);
  cairo_set_source_rgba(cr, ar, ag, ab, lit ? 0.42 : 0.18);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, ar, ag, ab, lit ? 0.85 : 0.35);
  cairo_set_line_width(cr, lit ? 2.0 : 1.2);
  cairo_stroke(cr);
  if (!label || !*label) return;
  cairo_set_source_rgb(cr, 0.94, 0.98, 0.94);
  cairo_set_font_size(cr, h >= 48 ? 16.0 : 14.0);
  cairo_text_extents_t te{};
  cairo_text_extents(cr, label, &te);
  cairo_move_to(cr, x + (w - te.width) / 2.0 - te.x_bearing,
                y + (h + te.height) / 2.0);
  cairo_show_text(cr, label);
}

void DrawHubStepRail(cairo_t* cr, double x, double y, int step_index, int total,
                     double ar, double ag, double ab) {
  for (int i = 0; i < total; ++i) {
    const double cx = x + i * 28.0;
    const bool on = i <= step_index;
    cairo_arc(cr, cx, y, on ? 5.5 : 4.0, 0, 2 * M_PI);
    cairo_set_source_rgba(cr, ar, ag, ab, on ? 0.95 : 0.25);
    cairo_fill(cr);
    if (i + 1 < total) {
      cairo_set_source_rgba(cr, ar, ag, ab, i < step_index ? 0.55 : 0.15);
      cairo_set_line_width(cr, 2.0);
      cairo_move_to(cr, cx + 8, y);
      cairo_line_to(cr, cx + 20, y);
      cairo_stroke(cr);
    }
  }
}

void DrawHubDockIcon(cairo_t* cr, HubHomeDock kind, double x, double y,
                     double s, double ar, double ag, double ab, bool running) {
  const double cx = x + s / 2.0;
  const double cy = y + s / 2.0;
  cairo_set_source_rgba(cr, 1, 1, 1, 0.10);
  RoundedRectPath(cr, x, y, s, s, 14.0);
  cairo_fill(cr);
  cairo_set_source_rgba(cr, ar, ag, ab, 0.85);
  cairo_set_line_width(cr, 1.7);
  switch (kind) {
    case HubHomeDock::Launchpad:
      for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c) {
          RoundedRectPath(cr, cx - 11 + c * 9, cy - 11 + r * 9, 6, 6, 1.5);
          cairo_fill(cr);
        }
      }
      break;
    case HubHomeDock::Store:
      RoundedRectPath(cr, cx - 11, cy - 12, 22, 24, 4);
      cairo_stroke(cr);
      cairo_move_to(cr, cx - 11, cy - 2);
      cairo_line_to(cr, cx + 11, cy - 2);
      cairo_stroke(cr);
      cairo_arc(cr, cx, cy + 4, 3.5, 0, 2 * M_PI);
      cairo_stroke(cr);
      break;
    case HubHomeDock::Devices:
      cairo_arc(cr, cx, cy - 2, 5, 0, 2 * M_PI);
      cairo_fill(cr);
      cairo_arc(cr, cx - 12, cy + 8, 3.5, 0, 2 * M_PI);
      cairo_fill(cr);
      cairo_arc(cr, cx + 12, cy + 8, 3.5, 0, 2 * M_PI);
      cairo_fill(cr);
      cairo_move_to(cr, cx, cy - 2);
      cairo_line_to(cr, cx - 12, cy + 8);
      cairo_move_to(cr, cx, cy - 2);
      cairo_line_to(cr, cx + 12, cy + 8);
      cairo_stroke(cr);
      break;
    case HubHomeDock::Network:
      for (int i = 1; i <= 3; ++i) {
        const double rr = 4.0 * i;
        cairo_arc(cr, cx, cy + 8, rr, -M_PI * 0.75, -M_PI * 0.25);
        cairo_stroke(cr);
      }
      cairo_arc(cr, cx, cy + 10, 2, 0, 2 * M_PI);
      cairo_fill(cr);
      break;
    case HubHomeDock::Settings:
      cairo_arc(cr, cx, cy, 7, 0, 2 * M_PI);
      cairo_stroke(cr);
      cairo_arc(cr, cx, cy, 2.5, 0, 2 * M_PI);
      cairo_fill(cr);
      for (int i = 0; i < 6; ++i) {
        const double a = i * M_PI / 3.0;
        cairo_move_to(cr, cx + std::cos(a) * 9, cy + std::sin(a) * 9);
        cairo_line_to(cr, cx + std::cos(a) * 13, cy + std::sin(a) * 13);
        cairo_stroke(cr);
      }
      break;
    case HubHomeDock::Lock:
      RoundedRectPath(cr, cx - 8, cy - 2, 16, 12, 3);
      cairo_stroke(cr);
      cairo_arc(cr, cx, cy - 2, 6, M_PI, 0);
      cairo_stroke(cr);
      break;
    default:
      break;
  }
  if (running) {
    cairo_set_source_rgba(cr, ar, ag, ab, 0.95);
    cairo_arc(cr, cx, y + s + 6, 2.4, 0, 2 * M_PI);
    cairo_fill(cr);
  }
}

void DrawHubHome(cairo_t* cr, State& st) {
  const double ar = st.theme.accent_r;
  const double ag = st.theme.accent_g;
  const double ab = st.theme.accent_b;
  const HubHomeLayout L = HubHomeMakeLayout(st.width, st.height);
  const bool ru = st.hub_home.lang == "ru";
  const bool locked =
      st.hub_home.locked || st.hub_home.panel == HubHomePanel::Lock;

  char clock[8] = "00:00";
  {
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    localtime_r(&now, &local);
    std::snprintf(clock, sizeof(clock), "%02d:%02d", local.tm_hour,
                  local.tm_min);
  }

  // Wallpaper wash (hidden under Launchpad blur wash).
  if (!locked && st.hub_home.panel != HubHomePanel::Launchpad) {
    cairo_pattern_t* wash = cairo_pattern_create_radial(
        L.cx, L.clock_y, 20, L.cx, L.clock_y, st.width * 0.55);
    cairo_pattern_add_color_stop_rgba(wash, 0.0, ar, ag, ab, 0.10);
    cairo_pattern_add_color_stop_rgba(wash, 1.0, ar, ag, ab, 0.0);
    cairo_set_source(cr, wash);
    cairo_paint(cr);
    cairo_pattern_destroy(wash);

    const double base = L.clock_y + 10;
    cairo_set_source_rgba(cr, 0.05, 0.12, 0.14, 0.85);
    cairo_move_to(cr, 0, base + 120);
    cairo_line_to(cr, st.width * 0.18, base + 40);
    cairo_line_to(cr, st.width * 0.32, base + 70);
    cairo_line_to(cr, L.cx, base - 30);
    cairo_line_to(cr, st.width * 0.68, base + 70);
    cairo_line_to(cr, st.width * 0.82, base + 40);
    cairo_line_to(cr, st.width, base + 120);
    cairo_close_path(cr);
    cairo_fill(cr);

    cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_NORMAL);
    cairo_set_font_size(cr, 96);
    cairo_set_source_rgba(cr, 0.95, 0.98, 0.97, 0.92);
    cairo_text_extents_t te{};
    cairo_text_extents(cr, clock, &te);
    cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, L.clock_y);
    cairo_show_text(cr, clock);
  }

  // Top menu bar (always on) — left title + right status only (no hub name).
  cairo_rectangle(cr, 0, 0, st.width, L.top_bar_h);
  cairo_set_source_rgba(cr, 0.06, 0.07, 0.08, 0.82);
  cairo_fill(cr);
  cairo_set_source_rgba(cr, 0.95, 0.97, 0.96, 0.92);
  cairo_set_font_size(cr, 13);
  cairo_move_to(cr, 16, 24);
  cairo_show_text(cr, st.hub_home.active_app_title.c_str());
  {
    // Prefer live netd line; never imply association from preferred_ssid alone.
    std::string net = st.hub_home.wifi_line;
    if (net.empty()) net = ru ? "Сеть —" : "Net —";
    if (net.size() > 36) net = net.substr(0, 34) + "…";
    std::string right = net + "   " + clock;
    cairo_text_extents_t re{};
    cairo_text_extents(cr, right.c_str(), &re);
    cairo_set_source_rgba(cr, 0.82, 0.88, 0.85, 0.9);
    cairo_move_to(cr, st.width - re.width - 44, 24);
    cairo_show_text(cr, right.c_str());
    // Daemon orb (voice entry affordance).
    const double ox = st.width - 22;
    const double oy = L.top_bar_h / 2.0;
    cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, st.daemon_online ? 0.9 : 0.25);
    cairo_arc(cr, ox, oy, 6, 0, 2 * M_PI);
    cairo_fill(cr);
  }

  if (locked) {
    DrawGlassPanel(cr, L.cx - 220, L.lock_field_y - 80, 440, 220, 0.94);
    cairo_set_source_rgb(cr, ar, ag, ab);
    cairo_set_font_size(cr, 20);
    const char* title = st.hub_home.recovery_mode
                            ? (ru ? "Восстановление" : "Recovery")
                            : (ru ? "Блокировка" : "Lock");
    cairo_text_extents_t tt{};
    cairo_text_extents(cr, title, &tt);
    cairo_move_to(cr, L.cx - tt.width / 2.0 - tt.x_bearing, L.lock_field_y - 40);
    cairo_show_text(cr, title);
    const double shake =
        st.hub_home.shake > 0 ? 8.0 * std::sin(st.hub_home.shake * 18.0) : 0.0;
    const double field_w = 320;
    const double field_x = L.cx - field_w / 2.0 + shake;
    const std::string* raw = &st.hub_home.lock_password;
    bool reveal = st.hub_home.show_lock;
    const char* empty_ph = ru ? "пароль…" : "password…";
    const char* go = ru ? "Разблок" : "Unlock";
    if (st.hub_home.recovery_mode) {
      reveal = true;
      go = ru ? "Далее" : "Continue";
      if (st.hub_home.recovery_phase == 0) {
        raw = &st.hub_home.recovery_input;
        empty_ph = ru ? "код…" : "recovery code…";
      } else if (st.hub_home.recovery_phase == 1) {
        raw = &st.hub_home.recovery_new_pin;
        reveal = st.hub_home.show_lock;
        empty_ph = ru ? "новый пароль…" : "new password…";
      } else {
        raw = &st.hub_home.recovery_new_confirm;
        reveal = st.hub_home.show_lock;
        empty_ph = ru ? "подтвердите…" : "confirm…";
        go = ru ? "Сбросить" : "Reset";
      }
    }
    std::string shown = reveal ? *raw : std::string(raw->size(), '*');
    if (shown.empty()) shown = reveal ? empty_ph : "••••••••";
    RoundedRectPath(cr, field_x, L.lock_field_y, field_w, 44, 12);
    cairo_set_source_rgba(cr, 0.05, 0.08, 0.1, 0.8);
    cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr, ar, ag, ab, 0.5);
    cairo_stroke(cr);
    cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
    cairo_set_font_size(cr, 16);
    cairo_move_to(cr, field_x + 16, L.lock_field_y + 28);
    cairo_show_text(cr, shown.c_str());
    if (!st.hub_home.lock_error.empty()) {
      cairo_set_source_rgb(cr, 1.0, 0.45, 0.4);
      cairo_set_font_size(cr, 13);
      cairo_text_extents_t ee{};
      cairo_text_extents(cr, st.hub_home.lock_error.c_str(), &ee);
      cairo_move_to(cr, L.cx - ee.width / 2.0 - ee.x_bearing,
                    L.lock_field_y - 12);
      cairo_show_text(cr, st.hub_home.lock_error.c_str());
    }
    DrawGlassChip(cr, L.cx - 80, L.lock_btn_y, 160, 44, ar, ag, ab, true, go);
    if (st.hub_home.recovery_mode) {
      DrawGlassChip(cr, L.cx - 80, L.lock_btn_y + 52, 160, 36, ar, ag, ab, false,
                    ru ? "Отмена" : "Cancel");
    }
  } else if (st.hub_home.panel == HubHomePanel::Launchpad) {
    cairo_set_source_rgba(cr, 0.04, 0.05, 0.06, 0.72);
    cairo_paint(cr);
    cairo_set_source_rgb(cr, 0.92, 0.95, 0.93);
    cairo_set_font_size(cr, 22);
    const char* title = ru ? "Программы" : "Launchpad";
    cairo_text_extents_t tt{};
    cairo_text_extents(cr, title, &tt);
    cairo_move_to(cr, L.cx - tt.width / 2.0 - tt.x_bearing, L.panel_y + 28);
    cairo_show_text(cr, title);
    if (st.hub_home.installed_packages.empty()) {
      cairo_set_font_size(cr, 14);
      cairo_set_source_rgba(cr, 0.7, 0.78, 0.74, 0.9);
      const char* empty =
          ru ? "Нет установленных приложений" : "No installed apps yet";
      cairo_text_extents_t ee{};
      cairo_text_extents(cr, empty, &ee);
      cairo_move_to(cr, L.cx - ee.width / 2.0 - ee.x_bearing, L.cx * 0.55);
      cairo_show_text(cr, empty);
    } else {
      const int cols = 4;
      const double cell = 110;
      const double grid_w = cols * cell;
      const double gx0 = L.cx - grid_w / 2.0;
      const double gy0 = L.panel_y + 56;
      for (size_t i = 0; i < st.hub_home.installed_packages.size() && i < 16;
           ++i) {
        const int col = static_cast<int>(i) % cols;
        const int row = static_cast<int>(i) / cols;
        const double ix = gx0 + col * cell;
        const double iy = gy0 + row * cell;
        DrawGlassChip(cr, ix, iy, cell - 16, 72, ar, ag, ab, false, "");
        cairo_set_source_rgb(cr, 0.9, 0.95, 0.92);
        cairo_set_font_size(cr, 11);
        std::string label = st.hub_home.installed_packages[i];
        if (label == kHubStorePackage) label = "Store";
        if (label.size() > 18) label = label.substr(0, 16) + "…";
        cairo_text_extents_t le{};
        cairo_text_extents(cr, label.c_str(), &le);
        cairo_move_to(cr, ix + (cell - 16 - le.width) / 2.0, iy + 48);
        cairo_show_text(cr, label.c_str());
      }
    }
  } else if (st.hub_home.panel == HubHomePanel::Devices) {
    DrawGlassPanel(cr, L.panel_x, L.panel_y, L.panel_w, L.panel_h, 0.92);
    cairo_set_source_rgb(cr, ar, ag, ab);
    cairo_set_font_size(cr, 20);
    const char* title = ru ? "Устройства" : "Devices";
    cairo_move_to(cr, L.panel_x + 28, L.panel_y + 36);
    cairo_show_text(cr, title);

    cairo_set_font_size(cr, 13);
    cairo_set_source_rgb(cr, 0.85, 0.92, 0.88);
    const std::string role_line =
        st.hub_home.hub_role.empty()
            ? (ru ? "Роль хаба: —" : "Hub role: —")
            : ((ru ? "Роль хаба: " : "Hub role: ") + st.hub_home.hub_role);
    cairo_move_to(cr, L.panel_x + 28, L.panel_y + 68);
    cairo_show_text(cr, role_line.c_str());
    cairo_move_to(cr, L.panel_x + 28, L.panel_y + 90);
    cairo_show_text(cr, st.hub_home.hub_keys_ok
                            ? (ru ? "Ключи site-hub: OK" : "site-hub keys: OK")
                            : (ru ? "Ключи site-hub: нет" : "site-hub keys: missing"));

    cairo_set_source_rgba(cr, 0.65, 0.72, 0.68, 0.95);
    cairo_set_font_size(cr, 12);
    cairo_move_to(cr, L.panel_x + 28, L.panel_y + 118);
    cairo_show_text(cr, ru ? "Minted QR-профили (не онлайн-флот):"
                           : "Minted QR profiles (not live fleet):");

    double y = L.panel_y + 142;
    if (st.hub_home.enroll_mints.empty()) {
      cairo_set_source_rgb(cr, 0.75, 0.8, 0.78);
      cairo_move_to(cr, L.panel_x + 28, y);
      cairo_show_text(cr, ru ? "Пока нет — создайте в Store → Enroll"
                             : "None yet — mint in Store → Enroll");
    } else {
      cairo_set_source_rgb(cr, 0.9, 0.95, 0.92);
      for (const auto& m : st.hub_home.enroll_mints) {
        if (y > L.panel_y + L.panel_h - 80) break;
        std::string line = m.label;
        if (line.size() > 64) line = line.substr(0, 62) + "…";
        cairo_move_to(cr, L.panel_x + 28, y);
        cairo_show_text(cr, line.c_str());
        y += 22;
      }
    }

    const double btn_y = L.panel_y + L.panel_h - 56;
    DrawGlassChip(cr, L.panel_x + 28, btn_y, 220, 40, ar, ag, ab, true,
                  ru ? "Открыть Store" : "Open Store");
  }

  // Floating glass dock (hidden while locked).
  if (!locked) {
    RoundedRectPath(cr, L.dock_bar_x, L.dock_y - 10, L.dock_bar_w, L.dock_bar_h,
                    22);
    cairo_set_source_rgba(cr, 0.08, 0.10, 0.12, 0.72);
    cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr, ar, ag, ab, 0.28);
    cairo_set_line_width(cr, 1.2);
    cairo_stroke(cr);

    for (int i = 0; i < static_cast<int>(HubHomeDock::Count); ++i) {
      const double sc = HubHomeDockScale(st.hub_home, i);
      const double s = L.dock_icon * sc;
      const double dx = HubHomeDockX(L, i) + (L.dock_icon - s) / 2.0;
      const double dy = L.dock_y + (L.dock_icon - s) / 2.0 - (sc - 1.0) * 10.0;
      const bool running =
          (static_cast<HubHomeDock>(i) == HubHomeDock::Store &&
           st.hub_home.store_running) ||
          (static_cast<HubHomeDock>(i) == HubHomeDock::Launchpad &&
           st.hub_home.panel == HubHomePanel::Launchpad);
      DrawHubDockIcon(cr, static_cast<HubHomeDock>(i), dx, dy, s, ar, ag, ab,
                      running);
    }
  }

  if (!st.hub_home.status.empty() && !locked) {
    cairo_set_font_size(cr, 11);
    cairo_set_source_rgba(cr, 0.6, 0.68, 0.64, 0.85);
    cairo_move_to(cr, 16, st.height - 8);
    cairo_show_text(cr, st.hub_home.status.c_str());
  }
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

  // Grid — skip on Hub home (wallpaper-like calm).
  if (!st.hub_home.active) {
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
  }

  // Brand — skip on Hub home (top bar already says PLNA OS).
  if (!st.hub_home.active) {
    cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 48.0);
    cairo_set_source_rgb(cr, st.theme.accent_r, st.theme.accent_g,
                         st.theme.accent_b);
    cairo_move_to(cr, 48, 78);
    cairo_show_text(cr, "PLNA");
    cairo_set_source_rgb(cr, 0.92, 0.95, 0.98);
    cairo_set_font_size(cr, 30);
    cairo_move_to(cr, 185, 78);
    cairo_show_text(cr, "OS");
  }

  // Chrome under brand — hide during Hub first-boot / Hub home (calm).
  if (!(st.blank_device && st.hub_claim) && !st.hub_home.active) {
    cairo_set_font_size(cr, 15);
    cairo_set_source_rgb(cr, 0.75, 0.9, 0.75);
    cairo_move_to(cr, 48, 112);
    const std::string hud =
        std::string("Security by devopstem  ·  ") + st.theme.name +
            "  ·  F2 Settings";
    cairo_show_text(cr, hud.c_str());
  }

  if (st.blank_device && st.hub_claim) {
    const double ar = st.theme.accent_r;
    const double ag = st.theme.accent_g;
    const double ab = st.theme.accent_b;
    const HubOobeLayout L =
        HubOobeMakeLayout(st.width, st.hub_oobe.step);
    const bool ru = st.hub_oobe.lang == "ru";

    cairo_pattern_t* wash = cairo_pattern_create_radial(
        L.cx, st.height * 0.35, 30, L.cx, st.height * 0.4, st.width * 0.45);
    cairo_pattern_add_color_stop_rgba(wash, 0.0, ar, ag, ab, 0.12);
    cairo_pattern_add_color_stop_rgba(wash, 1.0, ar, ag, ab, 0.0);
    cairo_set_source(cr, wash);
    cairo_paint(cr);
    cairo_pattern_destroy(wash);

    const double panel_w = std::min(560.0, st.width - 96.0);
    const double panel_x = L.cx - panel_w / 2.0;
    DrawGlassPanel(cr, panel_x, 120, panel_w, st.height - 160, 0.90);

    DrawHubStepRail(cr, L.cx - 56, 148, HubOobeStepIndex(st.hub_oobe.step),
                    kHubOobeRailSteps, ar, ag, ab);

    cairo_set_source_rgb(cr, ar, ag, ab);
    cairo_set_font_size(cr, 28);
    {
      const char* title = HubOobeTitle(st.hub_oobe);
      cairo_text_extents_t te{};
      cairo_text_extents(cr, title, &te);
      cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, L.title_y);
      cairo_show_text(cr, title);
    }

    if (st.hub_oobe.step == HubOobeStep::Language) {
      DrawGlassChip(cr, L.en_x, L.lang_y, L.lang_w, L.lang_h, ar, ag, ab,
                    st.hub_oobe.lang == "en", "English");
      DrawGlassChip(cr, L.ru_x, L.lang_y, L.lang_w, L.lang_h, ar, ag, ab,
                    st.hub_oobe.lang == "ru", "Русский");
      DrawGlassChip(cr, L.cont_x, L.cont_y, L.cont_w, L.cont_h, ar, ag, ab, true,
                    ru ? "Далее" : "Continue");
    } else if (st.hub_oobe.step == HubOobeStep::Network) {
      DrawGlassChip(cr, L.offline_x, L.offline_y, L.offline_w, L.offline_h, ar,
                    ag, ab, st.hub_oobe.wifi_ssid.empty(), "Offline mode");
      cairo_set_source_rgba(cr, 0.7, 0.8, 0.75, 0.9);
      cairo_set_font_size(cr, 12);
      const char* hint =
          st.hub_oobe.wifi_scan.empty()
              ? (ru ? "Сети не найдены — tap список = скан"
                    : "No networks — tap list to rescan")
              : (ru ? "Wi‑Fi (scroll если много)" : "Wi‑Fi (scroll if many)");
      cairo_text_extents_t te{};
      cairo_text_extents(cr, hint, &te);
      cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, L.list_y0 - 12);
      cairo_show_text(cr, hint);
      RoundedRectPath(cr, L.list_x - 8, L.list_y0 - 6, L.list_w + 16,
                      L.list_frame_h + 4, 12.0);
      cairo_set_source_rgba(cr, 0.08, 0.1, 0.14, 0.55);
      cairo_fill_preserve(cr);
      cairo_set_source_rgba(cr, ar, ag, ab, 0.25);
      cairo_stroke(cr);
      if (st.hub_oobe.wifi_scan.empty()) {
        cairo_set_source_rgb(cr, 0.6, 0.7, 0.65);
        cairo_set_font_size(cr, 13);
        const char* empty =
            ru ? "Пусто — Offline mode" : "Empty — use Offline mode";
        cairo_text_extents_t ee{};
        cairo_text_extents(cr, empty, &ee);
        cairo_move_to(cr, L.cx - ee.width / 2.0 - ee.x_bearing,
                      L.list_y0 + L.list_frame_h / 2.0);
        cairo_show_text(cr, empty);
      }
      const int n = static_cast<int>(st.hub_oobe.wifi_scan.size());
      for (int row = 0; row < kHubWifiVisible; ++row) {
        const int idx = st.hub_oobe.wifi_scroll + row;
        if (idx < 0 || idx >= n) break;
        const double top =
            L.list_y0 + static_cast<double>(row) * (L.list_h + L.list_gap);
        const auto& e = st.hub_oobe.wifi_scan[static_cast<size_t>(idx)];
        std::string label = e.ssid;
        if (label.size() > 28) label = label.substr(0, 27) + "…";
        if (e.signal > 0) label += "  " + std::to_string(e.signal) + "%";
        DrawGlassChip(cr, L.list_x, top, L.list_w, L.list_h, ar, ag, ab,
                      idx == st.hub_oobe.wifi_index, label.c_str());
      }
      if (n > kHubWifiVisible) {
        DrawGlassChip(cr, L.scroll_up_x, L.scroll_y, L.scroll_w, L.scroll_h, ar,
                      ag, ab, false, "Up");
        DrawGlassChip(cr, L.scroll_dn_x, L.scroll_y, L.scroll_w, L.scroll_h, ar,
                      ag, ab, false, "Down");
      }
      DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab, false,
                    ru ? "Назад" : "Back");
    } else if (st.hub_oobe.step == HubOobeStep::Sphere) {
      for (int i = 0; i < HubOobeSphereCount(); ++i) {
        const double top = L.profile_y0 +
                           static_cast<double>(i) * (L.profile_h + L.profile_gap);
        DrawGlassChip(cr, L.profile_x, top, L.profile_w, L.profile_h, ar, ag, ab,
                      i == st.hub_oobe.sphere_index,
                      HubOobeSphereLabel(st.hub_oobe, i));
      }
      DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab, false,
                    ru ? "Назад" : "Back");
    } else if (st.hub_oobe.step == HubOobeStep::Role) {
      const int n = HubOobeRoleChipCount(st.hub_oobe);
      for (int i = 0; i < n; ++i) {
        const double top = L.profile_y0 +
                           static_cast<double>(i) * (L.profile_h + L.profile_gap);
        const bool claimable = HubOobeRoleChipClaimable(st.hub_oobe, i);
        DrawGlassChip(cr, L.profile_x, top, L.profile_w, L.profile_h, ar, ag, ab,
                      claimable && i == st.hub_oobe.role_index,
                      HubOobeRoleChipLabel(st.hub_oobe, i));
      }
      DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab, false,
                    ru ? "Назад" : "Back");
    } else if (st.hub_oobe.step == HubOobeStep::SiteName) {
      const int n = HubOobeNamePresetCount(st.hub_oobe);
      for (int i = 0; i < n; ++i) {
        const double top = L.profile_y0 +
                           static_cast<double>(i) * (L.profile_h + L.profile_gap);
        DrawGlassChip(cr, L.profile_x, top, L.profile_w, L.profile_h, ar, ag, ab,
                      i == st.hub_oobe.name_index,
                      HubOobeNamePresetLabel(st.hub_oobe, i));
      }
      DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab, false,
                    ru ? "Назад" : "Back");
    } else if (st.hub_oobe.step == HubOobeStep::Recovery) {
      cairo_set_source_rgb(cr, 0.75, 0.88, 0.8);
      cairo_set_font_size(cr, 13);
      const char* hint =
          ru ? "Сканируйте QR или запишите код. Один раз. Не из пароля."
             : "Scan QR or write the code. One-time. Not from password.";
      cairo_text_extents_t he{};
      cairo_text_extents(cr, hint, &he);
      cairo_move_to(cr, L.cx - he.width / 2.0 - he.x_bearing, 188);
      cairo_show_text(cr, hint);
      {
        const auto qr = EncodeRecoveryQr(st.hub_oobe.recovery_secret);
        if (qr.size > 0) {
          const double max_side = 200.0;
          const double cell = max_side / static_cast<double>(qr.size);
          const double grid = cell * static_cast<double>(qr.size);
          const double gx = L.cx - grid / 2.0;
          const double gy = 200;
          // Quiet zone (white pad) for scanners.
          cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
          cairo_rectangle(cr, gx - cell * 2, gy - cell * 2, grid + cell * 4,
                          grid + cell * 4);
          cairo_fill(cr);
          cairo_set_source_rgb(cr, 0.02, 0.04, 0.05);
          for (int y = 0; y < qr.size; ++y) {
            for (int x = 0; x < qr.size; ++x) {
              if (!qr.modules[static_cast<size_t>(y * qr.size + x)]) continue;
              cairo_rectangle(cr, gx + x * cell, gy + y * cell, cell, cell);
              cairo_fill(cr);
            }
          }
        } else {
          cairo_set_source_rgb(cr, 1.0, 0.45, 0.4);
          cairo_set_font_size(cr, 14);
          const char* fail = "QR encode failed";
          cairo_text_extents_t fe{};
          cairo_text_extents(cr, fail, &fe);
          cairo_move_to(cr, L.cx - fe.width / 2.0 - fe.x_bearing, 280);
          cairo_show_text(cr, fail);
        }
      }
      const std::string shown =
          FormatRecoveryDisplay(st.hub_oobe.recovery_secret);
      cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
      cairo_set_font_size(cr, 16);
      cairo_text_extents_t te{};
      cairo_text_extents(cr, shown.c_str(), &te);
      cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, 430);
      cairo_show_text(cr, shown.c_str());
      DrawGlassChip(cr, L.next_x, L.next_y, L.next_w, L.next_h, ar, ag, ab, true,
                    ru ? "Сохранил" : "I saved it");
    } else if (st.hub_oobe.step == HubOobeStep::Password ||
               st.hub_oobe.step == HubOobeStep::Keys) {
      if (st.hub_oobe.step == HubOobeStep::Keys) {
        const double pulse = 0.25 + 0.15 * std::sin(st.pulse);
        cairo_set_source_rgba(cr, ar, ag, ab, pulse);
        cairo_arc(cr, L.cx, 280, 28, 0, 2 * M_PI);
        cairo_fill(cr);
        cairo_set_source_rgb(cr, 0.92, 0.96, 0.92);
        cairo_set_font_size(cr, 16);
        const char* kmsg = ru ? "Ed25519…" : "Ed25519 keygen…";
        cairo_text_extents_t te{};
        cairo_text_extents(cr, kmsg, &te);
        cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, 340);
        cairo_show_text(cr, kmsg);
      } else {
        const double shake =
            st.hub_oobe.login_shake > 0
                ? 8.0 * std::sin(st.hub_oobe.login_shake * 18.0)
                : 0.0;
        const std::string& raw = st.hub_oobe.password_first
                                     ? st.hub_oobe.password
                                     : st.hub_oobe.password_confirm;
        std::string shown =
            st.hub_oobe.show_password ? raw : std::string(raw.size(), '*');
        if (shown.empty()) {
          shown = st.hub_oobe.show_password ? (ru ? "ввод…" : "type…")
                                            : "••••••••";
        }
        RoundedRectPath(cr, L.field_x + shake, L.field_y, L.field_w, L.field_h,
                        12.0);
        if (!st.hub_oobe.field_error.empty()) {
          cairo_set_source_rgba(cr, 0.9, 0.2, 0.15, 0.35);
        } else {
          cairo_set_source_rgba(cr, 0.05, 0.08, 0.1, 0.8);
        }
        cairo_fill_preserve(cr);
        cairo_set_source_rgba(cr, !st.hub_oobe.field_error.empty() ? 1.0 : ar,
                              !st.hub_oobe.field_error.empty() ? 0.25 : ag,
                              !st.hub_oobe.field_error.empty() ? 0.2 : ab, 0.7);
        cairo_stroke(cr);
        cairo_save(cr);
        cairo_rectangle(cr, L.field_x + shake + 10, L.field_y + 4,
                        L.field_w - 20, L.field_h - 8);
        cairo_clip(cr);
        cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
        cairo_set_font_size(cr, 16);
        cairo_text_extents_t fe{};
        cairo_text_extents(cr, shown.c_str(), &fe);
        double tx = L.field_x + shake + 16;
        if (fe.width > L.field_w - 32) {
          tx = L.field_x + shake + L.field_w - 16 - fe.width;
        }
        cairo_move_to(cr, tx, L.field_y + 28);
        cairo_show_text(cr, shown.c_str());
        cairo_restore(cr);
        cairo_set_source_rgba(cr, 0.65, 0.75, 0.7, 0.95);
        cairo_set_font_size(cr, 11);
        const std::string rules =
            (ru ? "8+ · A-z · цифры · символы · max "
                : "8+ · A-z · digits · symbols · max ") +
            std::to_string(kHubPasswordMax) + "  (" +
            std::to_string(raw.size()) + ")";
        cairo_text_extents_t re{};
        cairo_text_extents(cr, rules.c_str(), &re);
        cairo_move_to(cr, L.cx - re.width / 2.0 - re.x_bearing, L.field_y - 8);
        cairo_show_text(cr, rules.c_str());
        if (!st.hub_oobe.field_error.empty()) {
          cairo_set_source_rgb(cr, 1.0, 0.45, 0.4);
          cairo_set_font_size(cr, 12);
          cairo_text_extents_t ee{};
          cairo_text_extents(cr, st.hub_oobe.field_error.c_str(), &ee);
          cairo_move_to(cr, L.cx - ee.width / 2.0 - ee.x_bearing,
                        L.toggle_y - 6);
          cairo_show_text(cr, st.hub_oobe.field_error.c_str());
        }
        DrawGlassChip(cr, L.toggle_x, L.toggle_y, L.toggle_w, L.toggle_h, ar,
                      ag, ab, st.hub_oobe.show_password,
                      st.hub_oobe.show_password
                          ? (ru ? "Скрыть" : "Hide")
                          : (ru ? "Показать" : "Show"));
        DrawGlassChip(cr, L.clear_x, L.clear_y, L.clear_w, L.clear_h, ar, ag, ab,
                      false, ru ? "Стереть" : "Clear");
        for (const auto& k :
             HubOobeOskKeys(L, st.hub_oobe.osk_shift, st.hub_oobe.caps_lock)) {
          DrawGlassChip(cr, k.x, k.y, k.w, k.h, ar, ag, ab, k.lit,
                        k.label.c_str());
        }
        DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab,
                      false, ru ? "Назад" : "Back");
        DrawGlassChip(cr, L.next_x, L.next_y, L.next_w, L.next_h, ar, ag, ab,
                      true, ru ? "Далее" : "Continue");
      }
    } else if (st.hub_oobe.step == HubOobeStep::Login) {
      const double shake =
          st.hub_oobe.login_shake > 0
              ? 10.0 * std::sin(st.hub_oobe.login_shake * 18.0)
              : 0.0;
      const std::string* raw = &st.hub_oobe.login_password;
      bool reveal = st.hub_oobe.show_login;
      const char* empty_ph = ru ? "пароль…" : "password…";
      const char* go_label = ru ? "Войти" : "Sign in";
      if (st.hub_oobe.recovery_entry) {
        reveal = true;
        go_label = ru ? "Далее" : "Continue";
        if (st.hub_oobe.recovery_phase == 0) {
          raw = &st.hub_oobe.recovery_input;
          empty_ph = ru ? "код восстановления…" : "recovery code…";
        } else if (st.hub_oobe.recovery_phase == 1) {
          raw = &st.hub_oobe.recovery_new_pin;
          reveal = st.hub_oobe.show_login;
          empty_ph = ru ? "новый пароль…" : "new password…";
        } else {
          raw = &st.hub_oobe.recovery_new_confirm;
          reveal = st.hub_oobe.show_login;
          empty_ph = ru ? "подтвердите…" : "confirm…";
          go_label = ru ? "Сбросить" : "Reset";
        }
      }
      std::string shown = reveal ? *raw : std::string(raw->size(), '*');
      if (shown.empty()) {
        shown = reveal ? empty_ph : "••••••••";
      }
      RoundedRectPath(cr, L.field_x + shake, L.login_y, L.field_w, L.field_h,
                      12.0);
      if (st.hub_oobe.login_error || !st.hub_oobe.field_error.empty()) {
        cairo_set_source_rgba(cr, 0.9, 0.2, 0.15, 0.35);
      } else {
        cairo_set_source_rgba(cr, 0.05, 0.08, 0.1, 0.8);
      }
      cairo_fill_preserve(cr);
      cairo_set_source_rgba(cr, st.hub_oobe.login_error ? 1.0 : ar,
                            st.hub_oobe.login_error ? 0.25 : ag,
                            st.hub_oobe.login_error ? 0.2 : ab, 0.7);
      cairo_stroke(cr);
      cairo_save(cr);
      cairo_rectangle(cr, L.field_x + shake + 10, L.login_y + 4, L.field_w - 20,
                      L.field_h - 8);
      cairo_clip(cr);
      cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
      cairo_set_font_size(cr, 16);
      cairo_text_extents_t fe{};
      cairo_text_extents(cr, shown.c_str(), &fe);
      double tx = L.field_x + shake + 16;
      if (fe.width > L.field_w - 32)
        tx = L.field_x + shake + L.field_w - 16 - fe.width;
      cairo_move_to(cr, tx, L.login_y + 28);
      cairo_show_text(cr, shown.c_str());
      cairo_restore(cr);
      if (!st.hub_oobe.field_error.empty()) {
        cairo_set_source_rgb(cr, 1.0, 0.45, 0.4);
        cairo_set_font_size(cr, 12);
        cairo_text_extents_t te{};
        cairo_text_extents(cr, st.hub_oobe.field_error.c_str(), &te);
        cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, L.toggle_y - 6);
        cairo_show_text(cr, st.hub_oobe.field_error.c_str());
      }
      if (!st.hub_oobe.recovery_entry) {
        DrawGlassChip(cr, L.toggle_x, L.toggle_y, L.toggle_w, L.toggle_h, ar, ag,
                      ab, st.hub_oobe.show_login,
                      st.hub_oobe.show_login ? (ru ? "Скрыть" : "Hide")
                                             : (ru ? "Показать" : "Show"));
      } else if (st.hub_oobe.recovery_phase > 0) {
        DrawGlassChip(cr, L.toggle_x, L.toggle_y, L.toggle_w, L.toggle_h, ar, ag,
                      ab, st.hub_oobe.show_login,
                      st.hub_oobe.show_login ? (ru ? "Скрыть" : "Hide")
                                             : (ru ? "Показать" : "Show"));
      }
      DrawGlassChip(cr, L.clear_x, L.clear_y, L.clear_w, L.clear_h, ar, ag, ab,
                    false, ru ? "Стереть" : "Clear");
      for (const auto& k :
           HubOobeOskKeys(L, st.hub_oobe.osk_shift, st.hub_oobe.caps_lock)) {
        DrawGlassChip(cr, k.x, k.y, k.w, k.h, ar, ag, ab, k.lit, k.label.c_str());
      }
      DrawGlassChip(cr, L.back_x, L.back_y, L.back_w, L.back_h, ar, ag, ab, false,
                    ru ? "Назад" : "Back");
      DrawGlassChip(cr, L.next_x, L.login_btn_y, L.next_w, L.next_h, ar, ag, ab,
                    true, go_label);
    } else if (st.hub_oobe.step == HubOobeStep::Splash) {
      const double pulse = 0.35 + 0.2 * std::sin(st.pulse);
      cairo_set_source_rgba(cr, ar, ag, ab, pulse);
      cairo_arc(cr, L.cx, 270, 36, 0, 2 * M_PI);
      cairo_fill(cr);
      cairo_set_source_rgb(cr, 0.95, 0.98, 0.95);
      cairo_set_font_size(cr, 22);
      const char* hello =
          ru ? "Добро пожаловать в PLNA OS" : "Welcome to PLNA OS";
      cairo_text_extents_t te{};
      cairo_text_extents(cr, hello, &te);
      cairo_move_to(cr, L.cx - te.width / 2.0 - te.x_bearing, 340);
      cairo_show_text(cr, hello);
    }
  } else if (st.blank_device) {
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
  } else if (st.hub_home.active) {
    DrawHubHome(cr, st);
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

  // Daemon orb — hidden during Hub first-boot / Hub home.
  if (!(st.blank_device && st.hub_claim) && !st.hub_home.active) {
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
  }

  // Brightness dim (ui_prefs) — overlay until powerd backlight exists.
  if (st.prefs.brightness < 100) {
    const double dim = 1.0 - (st.prefs.brightness / 100.0);
    cairo_set_source_rgba(cr, 0, 0, 0, dim * 0.85);
    cairo_paint(cr);
  }

  if (st.setup.open) {
    DrawGlassPanel(cr, 48, 120, st.width - 96, st.height - 180, 0.9);
    SetupUiPaint(cr, st.setup, st.width, st.height, st.theme.accent_r,
                 st.theme.accent_g, st.theme.accent_b);
    cairo_destroy(cr);
    cairo_surface_destroy(csurf);
    buf->busy = true;
    if (!st.frame_cb) {
      st.frame_cb = wl_surface_frame(st.surface);
      wl_callback_add_listener(st.frame_cb, &kFrameListener, &st);
    }
    wl_surface_attach(st.surface, buf->buffer, 0, 0);
    wl_surface_damage(st.surface, 0, 0, st.width, st.height);
    wl_surface_commit(st.surface);
    st.dirty = false;
    return;
  }

  // Blank OOBE / Hub home own the viewport — no services list over them.
  if (st.blank_device || st.hub_home.active) {
    cairo_destroy(cr);
    cairo_surface_destroy(csurf);
    buf->busy = true;
    if (!st.frame_cb) {
      st.frame_cb = wl_surface_frame(st.surface);
      wl_callback_add_listener(st.frame_cb, &kFrameListener, &st);
    }
    wl_surface_attach(st.surface, buf->buffer, 0, 0);
    wl_surface_damage(st.surface, 0, 0, st.width, st.height);
    wl_surface_commit(st.surface);
    st.dirty = false;
    return;
  }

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

  if (!st.hub_home.active) {
    cairo_set_font_size(cr, 13);
    cairo_set_source_rgb(cr, 0.6, 0.7, 0.65);
    cairo_move_to(cr, 48, st.height - 24);
    if (st.kiosk.enabled && st.kiosk.mode == "kiosk") {
      cairo_show_text(cr, "KIOSK LOCKED  ·  admin pin required to exit");
    } else if (st.nested) {
      cairo_show_text(cr, "PLNA nested compositor  ·  close window to exit");
    }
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

void PointerEnter(void* data, wl_pointer*, uint32_t, wl_surface*, wl_fixed_t sx,
                  wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->pointer_x = wl_fixed_to_double(sx);
  st->pointer_y = wl_fixed_to_double(sy);
}
void PointerLeave(void*, wl_pointer*, uint32_t, wl_surface*) {}
void PointerMotion(void* data, wl_pointer*, uint32_t, wl_fixed_t sx,
                   wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->pointer_x = wl_fixed_to_double(sx);
  st->pointer_y = wl_fixed_to_double(sy);
  if (st->hub_home.active && !st->setup.open &&
      HubHomeUiMotion(&st->hub_home, st->pointer_x, st->pointer_y, st->width,
                      st->height)) {
    st->dirty = true;
  }
}
void PointerButton(void* data, wl_pointer*, uint32_t /*serial*/,
                   uint32_t /*time*/, uint32_t button, uint32_t state) {
  auto* st = static_cast<State*>(data);
  // BTN_LEFT = 0x110
  if (button != 0x110u || state != WL_POINTER_BUTTON_STATE_PRESSED) return;
  if (st->setup.open || st->setup.reclaim_hub) {
    if (st->setup.open &&
        SetupUiClick(&st->setup, st->root, st->pointer_x, st->pointer_y,
                     st->width, st->height)) {
      if (ApplyFactoryReclaim(st)) {
        st->dirty = true;
        return;
      }
      if (st->setup.open) {
        st->prefs = st->setup.prefs;
        st->theme = LoadTheme(st->root, st->prefs.theme);
      } else {
        // EXIT without SAVE — revert live preview to persisted prefs.
        st->prefs = LoadUiPrefs(st->root);
        st->theme = LoadTheme(st->root, st->prefs.theme);
      }
      st->dirty = true;
    } else if (ApplyFactoryReclaim(st)) {
      st->dirty = true;
    }
    return;
  }
  if (st->hub_home.active) {
    HubHomeAction action;
    if (HubHomeUiClick(&st->hub_home, st->root, st->pointer_x, st->pointer_y,
                       st->width, st->height, &action)) {
      st->dirty = true;
      const bool need_pin =
          st->kiosk.settings_gate == "owner_pin" || !st->kiosk.allow_settings;
      if (action.kind == HubHomeActionKind::OpenSettings) {
        SetupUiOpen(&st->setup, st->root, need_pin || st->kiosk.enabled,
                    SetupPanel::System);
      } else if (action.kind == HubHomeActionKind::OpenNetworkSettings) {
        SetupUiOpen(&st->setup, st->root, need_pin || st->kiosk.enabled,
                    SetupPanel::Network);
      } else if (action.kind == HubHomeActionKind::LaunchPackage &&
                 !action.package.empty()) {
        // Landlock apps may only AF_UNIX under run/plna-app-ipc.
        const bool nest_ok =
            st->nested != nullptr &&
            WaylandSocketForAppIpc(st->root, st->nest_display);
        if (!nest_ok) {
          st->hub_home.status =
              "DENIED: app launch needs nested Wayland (plna-app-ipc)";
        } else if (action.package == kHubStorePackage && st->store_pid > 0 &&
                   ::kill(st->store_pid, 0) == 0) {
          st->hub_home.store_running = true;
          st->hub_home.active_app_title = "PLNA Store";
          st->hub_home.status = "Store already running";
        } else {
          const pid_t pid =
              LaunchKioskPackage(st->root, action.package, st->nest_display);
          if (pid > 0) {
            st->child_pids.push_back(pid);
            if (action.package == kHubStorePackage) {
              st->store_pid = pid;
              st->hub_home.store_running = true;
              st->hub_home.active_app_title = "PLNA Store";
            }
            st->hub_home.status = std::string("launched ") + action.package;
          } else {
            st->hub_home.status =
                std::string("DENIED: spawn ") + action.package +
                " (need package install + plna-spawn)";
          }
        }
      }
    }
    return;
  }
  if (!st->blank_device) return;
  if (st->hub_claim) {
    if (HubOobeUiClick(&st->hub_oobe, st->root, st->pointer_x, st->pointer_y,
                       st->width)) {
      st->dirty = true;
      if (st->hub_oobe.done) {
        st->blank_device = NeedsOobe(st->root);
        st->hub_claim = NeedsHubClaim(st->root);
        st->kiosk = LoadKiosk(st->root, st->opt.kiosk);
        st->prefs = LoadUiPrefs(st->root);
        if (IsHubPcBoard(st->root) && !st->hub_claim) {
          HubHomeUiInit(&st->hub_home, st->root);
        }
      }
    }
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
void PointerAxisDiscrete(void* data, wl_pointer*, uint32_t axis,
                         int32_t discrete) {
  auto* st = static_cast<State*>(data);
  if (!st->blank_device || !st->hub_claim) return;
  if (axis != WL_POINTER_AXIS_VERTICAL_SCROLL || discrete == 0) return;
  if (HubOobeUiScroll(&st->hub_oobe, discrete)) st->dirty = true;
}
void PointerAxisValue120(void*, wl_pointer*, uint32_t, int32_t) {}
void PointerAxisRelativeDirection(void*, wl_pointer*, uint32_t, uint32_t) {}
void PointerWarp(void*, wl_pointer*, wl_fixed_t, wl_fixed_t) {}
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
    .axis_value120 = PointerAxisValue120,
    .axis_relative_direction = PointerAxisRelativeDirection,
    .warp = PointerWarp,
};

void KeyboardKeymap(void* data, wl_keyboard*, uint32_t format, int32_t fd,
                    uint32_t size) {
  auto* st = static_cast<State*>(data);
  if (fd < 0) return;
  // WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 == 1
  if (format != 1u ||
      !XkbInputLoadKeymapFd(&st->xkb, fd, size)) {
    if (format != 1u) ::close(fd);
    if (!XkbInputReady(st->xkb)) XkbInputLoadFallbackUsRu(&st->xkb);
  }
}
void KeyboardEnter(void*, wl_keyboard*, uint32_t, wl_surface*, wl_array*) {}
void KeyboardLeave(void*, wl_keyboard*, uint32_t, wl_surface*) {}
void KeyboardKey(void* data, wl_keyboard*, uint32_t /*serial*/, uint32_t /*time*/,
                 uint32_t key, uint32_t state) {
  auto* st = static_cast<State*>(data);
  const bool pressed = (state == WL_KEYBOARD_KEY_STATE_PRESSED);
  uint32_t linux_code = key + 8;
  std::string text;
  bool shift = st->ShiftHeld();
  bool caps = st->caps_lock;
  bool ctrl = st->ctrl_down;

  if (XkbInputReady(st->xkb)) {
    XkbKeyResult kr;
    if (XkbInputKey(&st->xkb, key, pressed, &kr)) {
      shift = kr.shift;
      caps = kr.caps;
      ctrl = kr.ctrl;
      st->shift_down = kr.shift;
      st->ctrl_down = kr.ctrl;
      st->caps_lock = kr.caps;
      if (!pressed) return;
      if (kr.keysym == XKB_KEY_Escape) linux_code = 1;
      else if (kr.keysym == XKB_KEY_BackSpace) linux_code = 14;
      else if (kr.keysym == XKB_KEY_Return || kr.keysym == XKB_KEY_KP_Enter)
        linux_code = 28;
      else if (kr.keysym == XKB_KEY_Tab || kr.keysym == XKB_KEY_ISO_Left_Tab)
        linux_code = 15;
      else if (kr.keysym == XKB_KEY_F2) linux_code = 60;
      else if (kr.keysym == XKB_KEY_Caps_Lock) linux_code = 58;
      else if (kr.keysym == XKB_KEY_Delete) linux_code = 111;
      text = std::move(kr.utf8);
    }
  } else {
    if (linux_code == 42 || linux_code == 54) {
      st->shift_down = pressed;
      return;
    }
    if (linux_code == 29 || linux_code == 97) {
      st->ctrl_down = pressed;
      return;
    }
    if (linux_code == 58 && pressed) {
      st->caps_lock = !st->caps_lock;
      st->dirty = true;
      return;
    }
    if (!pressed) return;
    shift = st->ShiftHeld();
    caps = st->caps_lock;
    ctrl = st->ctrl_down;
  }

  // KEY_F2=60 — BIOS-like system setup (not during blank OOBE).
  // While Hub lock is up, F2 is reserved for recovery streak (F2×5), not Setup.
  if (linux_code == 60 && !st->blank_device &&
      !(st->hub_home.active &&
        (st->hub_home.locked || st->hub_home.panel == HubHomePanel::Lock ||
         st->hub_home.recovery_mode))) {
    if (st->setup.open) {
      SetupUiClose(&st->setup);
      st->prefs = LoadUiPrefs(st->root);
      st->theme = LoadTheme(st->root, st->prefs.theme);
    } else {
      const bool need_pin =
          st->kiosk.settings_gate == "owner_pin" || !st->kiosk.allow_settings;
      SetupUiOpen(&st->setup, st->root, need_pin || st->kiosk.enabled);
    }
    st->dirty = true;
    return;
  }
  // Password fields: no select/copy/paste by design (secrets stay masked).
  if (ctrl) return;

  if (st->setup.open || st->setup.reclaim_hub) {
    if (st->setup.open &&
        SetupUiKey(&st->setup, st->root, linux_code, shift, caps, text)) {
      if (ApplyFactoryReclaim(st)) {
        st->dirty = true;
        return;
      }
      if (st->setup.open) {
        st->prefs = st->setup.prefs;
        st->theme = LoadTheme(st->root, st->prefs.theme);
      } else {
        st->prefs = LoadUiPrefs(st->root);
        st->theme = LoadTheme(st->root, st->prefs.theme);
      }
      st->dirty = true;
    } else if (ApplyFactoryReclaim(st)) {
      st->dirty = true;
    }
    return;
  }
  if (st->hub_home.active) {
    if (HubHomeUiKey(&st->hub_home, st->root, linux_code, shift, text)) {
      st->dirty = true;
    }
    return;
  }
  if (!st->blank_device) return;
  if (st->hub_claim) {
    if (HubOobeUiKey(&st->hub_oobe, st->root, linux_code, shift, text)) {
      st->dirty = true;
      if (st->hub_oobe.done) {
        st->blank_device = NeedsOobe(st->root);
        st->hub_claim = NeedsHubClaim(st->root);
        st->kiosk = LoadKiosk(st->root, st->opt.kiosk);
        st->prefs = LoadUiPrefs(st->root);
        if (IsHubPcBoard(st->root) && !st->hub_claim) {
          HubHomeUiInit(&st->hub_home, st->root);
        }
      }
    }
    return;
  }
  if (OobeUiKey(&st->oobe, st->root, linux_code, text, st->opt.enroll_bin,
                st->opt.hub_pub, st->opt.hub_store, st->opt.packaged_bin,
                st->opt.securityd_bin)) {
    st->dirty = true;
    if (st->oobe.done) st->blank_device = NeedsOobe(st->root);
  }
}
void KeyboardModifiers(void* data, wl_keyboard*, uint32_t /*serial*/,
                       uint32_t mods_depressed, uint32_t mods_latched,
                       uint32_t mods_locked, uint32_t group) {
  auto* st = static_cast<State*>(data);
  if (XkbInputReady(st->xkb)) {
    XkbInputModifiers(&st->xkb, mods_depressed, mods_latched, mods_locked,
                      group);
    st->shift_mod =
        xkb_state_mod_name_is_active(st->xkb.state, XKB_MOD_NAME_SHIFT,
                                     XKB_STATE_MODS_EFFECTIVE) == 1;
    st->ctrl_down =
        xkb_state_mod_name_is_active(st->xkb.state, XKB_MOD_NAME_CTRL,
                                     XKB_STATE_MODS_EFFECTIVE) == 1;
    st->caps_lock =
        xkb_state_mod_name_is_active(st->xkb.state, XKB_MOD_NAME_CAPS,
                                     XKB_STATE_MODS_EFFECTIVE) == 1;
    return;
  }
  st->shift_mod = (mods_depressed & 0x1u) != 0;
  if ((mods_locked & 0x2u) != 0) st->caps_lock = true;
}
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
bool KioskExitBlocked(const State& st) {
  if (!st.kiosk.enabled) return false;
  // Fail closed: soft mode without PIN still cannot dismiss the shell when
  // settings are gated or disallowed.
  if (st.kiosk.settings_gate == "owner_pin" || !st.kiosk.allow_settings) {
    return true;
  }
  if (st.kiosk.allow_settings && st.kiosk.settings_gate.empty()) return false;
  return st.kiosk.mode != "soft";
}

void ToplevelClose(void* data, xdg_toplevel*) {
  auto* st = static_cast<State*>(data);
  if (KioskExitBlocked(*st)) return;
  st->running = false;
}
void ToplevelConfigureBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void ToplevelWmCapabilities(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kToplevelListener = {
    ToplevelConfigure, ToplevelClose, ToplevelConfigureBounds,
    ToplevelWmCapabilities};

}  // namespace

pid_t LaunchOnNested(const std::string& bin, const std::string& socket) {
  if (bin.empty() || bin[0] != '/') {
    std::cerr << "plna-shell: DENIED launch — absolute path required\n";
    return -1;
  }
  if (::access(bin.c_str(), X_OK) != 0) return -1;
  const pid_t pid = ::fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    ::setpgid(0, 0);
    ::setenv("WAYLAND_DISPLAY", socket.c_str(), 1);
    ::execl(bin.c_str(), bin.c_str(), static_cast<char*>(nullptr));
    std::cerr << "plna-shell: exec failed: " << bin << "\n";
    _exit(127);
  }
  return pid;
}

std::string ResolveSpawnBin(const std::string& root) {
  std::vector<fs::path> candidates;
  if (const char* e = std::getenv("PLNA_SPAWN_BIN")) {
    if (*e) candidates.emplace_back(e);
  }
  candidates.push_back(fs::path(root) / "bin" / "plna-spawn");
  candidates.push_back(fs::path(root) / "system" / "plna-spawn" / "plna-spawn");
  char self[PATH_MAX];
  const ssize_t n = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
  if (n > 0) {
    self[n] = '\0';
    const fs::path me(self);
    candidates.push_back(me.parent_path().parent_path() / "plna-spawn" /
                         "plna-spawn");
    candidates.push_back(me.parent_path() / "plna-spawn");
  }
  for (const auto& c : candidates) {
    if (c.empty() || c.string()[0] != '/' ||
        c.string().find("..") != std::string::npos) {
      continue;
    }
    std::error_code ec;
    const fs::path canon = fs::weakly_canonical(c, ec);
    if (ec) continue;
    if (canon.filename() != "plna-spawn") continue;
    if (::access(canon.c_str(), X_OK) != 0) continue;
    return canon.string();
  }
  return {};
}

bool WaylandSocketForAppIpc(const std::string& root,
                            const std::string& wayland_socket) {
  if (root.empty() || wayland_socket.empty() || wayland_socket[0] != '/') {
    return false;
  }
  if (wayland_socket.find("..") != std::string::npos) return false;
  std::error_code ec;
  const fs::path want =
      fs::weakly_canonical(fs::path(root) / "run" / "plna-app-ipc", ec);
  if (ec) return false;
  const fs::path got = fs::weakly_canonical(fs::path(wayland_socket).parent_path(),
                                            ec);
  if (ec) return false;
  return got == want;
}

// Kiosk apps go through plna-spawn (Landlock/seccomp/netns) — never raw execl.
pid_t LaunchKioskPackage(const std::string& root, const std::string& package,
                         const std::string& wayland_socket) {
  if (package.empty() || package.find('/') != std::string::npos ||
      package.find("..") != std::string::npos) {
    return -1;
  }
  if (!WaylandSocketForAppIpc(root, wayland_socket)) {
    std::cerr << "plna-shell: DENIED kiosk launch — WAYLAND_DISPLAY must be "
                 "absolute under run/plna-app-ipc\n";
    return -1;
  }
  const fs::path manifest =
      fs::path(root) / "data" / "system" / "packages" / (package + ".json");
  if (!fs::is_regular_file(manifest)) return -1;

  const std::string spawn = ResolveSpawnBin(root);
  if (spawn.empty()) {
    std::cerr << "plna-shell: DENIED kiosk launch — plna-spawn absolute path "
                 "missing\n";
    return -1;
  }

  const pid_t pid = ::fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    ::setpgid(0, 0);
    ::setenv("WAYLAND_DISPLAY", wayland_socket.c_str(), 1);
    ::execl(spawn.c_str(), spawn.c_str(), "--root", root.c_str(), "--package",
            package.c_str(), static_cast<char*>(nullptr));
    std::cerr << "plna-shell: plna-spawn exec failed\n";
    _exit(127);
  }
  return pid;
}

int RunWaylandShell(const ShellOptions& opt) {
  State st;
  XkbInputInit(&st.xkb);
  struct XkbGuard {
    XkbInput* p;
    ~XkbGuard() { XkbInputDestroy(p); }
  } xkb_guard{&st.xkb};
  if (!XkbInputLoadFallbackUsRu(&st.xkb)) {
    std::cerr << "plna-shell: WARN xkb fallback us,ru failed\n";
  }
  st.root = opt.root;
  st.opt = opt;
  st.prefs = LoadUiPrefs(opt.root);
  const std::string theme_name =
      !st.prefs.theme.empty() ? st.prefs.theme : opt.theme;
  st.theme = LoadTheme(opt.root, theme_name);
  st.kiosk = LoadKiosk(opt.root, opt.kiosk);
  st.hub_claim = NeedsHubClaim(opt.root);
  st.blank_device = st.hub_claim || NeedsTerminalOobe(opt.root);
  if (st.hub_claim) {
    HubOobeUiInit(&st.hub_oobe, st.root);
    st.hub_oobe.seed_packages_dir = st.opt.seed_packages_dir;
    st.hub_oobe.packaged_bin = st.opt.packaged_bin;
  } else if (st.blank_device) {
    OobeUiInit(&st.oobe, st.root);
  } else if (IsHubPcBoard(opt.root)) {
    HubHomeUiInit(&st.hub_home, st.root);
  }
  RefreshStatus(st);

  // Nested socket under sysroot so Landlocked apps can connect (not XDG_RUNTIME).
  std::string nest_display = opt.nested_socket;
  if (opt.nested && (nest_display.empty() || nest_display[0] != '/')) {
    const fs::path abs =
        fs::path(opt.root) / "run" / "plna-app-ipc" /
        (nest_display.empty() ? "wayland-0" : nest_display);
    nest_display = abs.string();
  }

  // Only publish nest_display when nested compositor is actually up.
  st.nest_display.clear();
  NestedCompositor nested;
  if (opt.nested) {
    std::string err;
    if (!nested.Start(nest_display, err)) {
      std::cerr << "plna-shell: nested compositor failed: " << err << "\n";
      return 1;
    }
    st.nested = &nested;
    st.nest_display = nest_display;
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

  // Kiosk never takes raw --launch (bypass of plna-spawn).
  if (st.kiosk.enabled && !opt.launch.empty()) {
    std::cerr << "plna-shell: DENIED --launch under kiosk (use launcher_package)\n";
    return 1;
  }

  for (const auto& app : opt.launch) {
    const pid_t pid = LaunchOnNested(app, nest_display);
    if (pid > 0) {
      st.child_pids.push_back(pid);
      std::cout << "plna-shell: launched " << app << " pid=" << pid << " on "
                << nest_display << "\n";
    }
  }

  // Enrolled kiosk: plna-spawn only (Landlock/seccomp/netns). Fail closed.
  if (!st.blank_device && st.kiosk.enabled && opt.nested &&
      !st.kiosk.launcher_package.empty()) {
    const pid_t pid =
        LaunchKioskPackage(st.root, st.kiosk.launcher_package, nest_display);
    if (pid > 0) {
      st.child_pids.push_back(pid);
      std::cout << "plna-shell: kiosk via plna-spawn package="
                << st.kiosk.launcher_package << " pid=" << pid << "\n";
    } else {
      std::cerr << "plna-shell: DENIED kiosk launcher "
                << st.kiosk.launcher_package << "\n";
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
        // Kiosk gate: transport death must not tear down the session.
        if (!KioskExitBlocked(st)) st.running = false;
        break;
      }
    }
    if (!st.running) break;
    if (wl_display_flush(st.display) < 0) {
      if (KioskExitBlocked(st)) {
        ::poll(nullptr, 0, 250);
        continue;
      }
      break;
    }

    pollfd pfds[2];
    int nfds = 0;
    pfds[nfds++] = pollfd{host_fd, POLLIN, 0};
    if (nest_fd >= 0) pfds[nfds++] = pollfd{nest_fd, POLLIN, 0};

    const int pr = ::poll(pfds, nfds, 16);
    if (pr < 0) {
      if (KioskExitBlocked(st) && errno == EINTR) continue;
      if (KioskExitBlocked(st)) {
        ::poll(nullptr, 0, 250);
        continue;
      }
      break;
    }

    if (pfds[0].revents & POLLIN) {
      wl_display_read_events(st.display);
      if (wl_display_dispatch_pending(st.display) == -1) {
        if (KioskExitBlocked(st)) continue;
        break;
      }
    } else {
      wl_display_cancel_read(st.display);
    }
    if (nest_fd >= 0 && nfds > 1 && (pfds[1].revents & POLLIN)) {
      st.nested->Poll();
    }

    // Reap exited apps — clear Store running-dot (no lying neon).
    for (auto it = st.child_pids.begin(); it != st.child_pids.end();) {
      int status = 0;
      const pid_t r = ::waitpid(*it, &status, WNOHANG);
      if (r > 0) {
        if (*it == st.store_pid) {
          st.store_pid = -1;
          st.hub_home.store_running = false;
          if (st.hub_home.active_app_title == "PLNA Store") {
            st.hub_home.active_app_title = "PLNA OS";
          }
          st.dirty = true;
        }
        it = st.child_pids.erase(it);
      } else {
        ++it;
      }
    }
  }

  // Gated kiosk: never SIGTERM apps on unclean host-display death (no PIN).
  if (!KioskExitBlocked(st)) {
    for (pid_t p : st.child_pids) {
      ::kill(-p, SIGTERM);
      ::kill(p, SIGTERM);
    }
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
