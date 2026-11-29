#include <cairo/cairo.h>
#include <poll.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <cerrno>

#include <nlohmann/json.hpp>

#include "plna/sdk/client.hpp"
#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

constexpr int kWindowW = 720;
constexpr int kWindowH = 1280;
constexpr double kPi = 3.14159265358979323846;
// glass_neon accent #39FF14 on #070A0F
constexpr double kNeonR = 57.0 / 255.0;
constexpr double kNeonG = 255.0 / 255.0;
constexpr double kNeonB = 20.0 / 255.0;
constexpr double kBgR = 7.0 / 255.0;
constexpr double kBgG = 10.0 / 255.0;
constexpr double kBgB = 15.0 / 255.0;

struct AisleSeed {
  int id;
  const char* label;
  int beacon_minor;
};

constexpr AisleSeed kDefaultAisles[] = {
    {1, "Aisle 1 — Grocery", 101},
    {2, "Aisle 2 — Household", 102},
    {3, "Aisle 3 — Personal care", 103},
};

struct AisleRow {
  int id = 0;
  std::string label;
  int beacon_minor = 0;
};

struct PlanogramView {
  std::vector<AisleRow> aisles;
  int minor = 0;
  double rssi = 0;
  std::string beacon_label;
  bool mapped = false;
  int aisle_id = 0;
  std::string aisle_label;
  bool wifi_ok = false;
  std::string wifi_ssid;
  std::string wifi_link;
};

struct Options {
  std::string root = "sysroot";
  std::string token;
  bool headless = false;
  bool help = false;
  bool ui_smoke = false;
  bool ui_seconds_set = false;
  int ui_seconds = 0;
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
  const PlanogramView* view = nullptr;
};

void PrintHelp() {
  std::cout
      << "planogram — PLNA Planogram (Security by digopstem/devopstem)\n"
      << "\n"
      << "Usage: planogram [options]\n"
      << "\n"
      << "  --root PATH       Sysroot (default: sysroot)\n"
      << "  --token TOKEN     Capability token (or PLNA_CAP_TOKEN)\n"
      << "  --headless        Sync only, do not open a window\n"
      << "  --ui-seconds N    Close the window after N seconds\n"
      << "  --ui-smoke        Close the window after 5 seconds\n"
      << "  --help            Show this help\n"
      << "\n"
      << "With WAYLAND_DISPLAY set, opens a glass_neon Wayland window.\n"
      << "Without it, runs the headless sync and exits 0.\n"
      << "PLNA_HEADLESS=1 is the same as --headless.\n"
      << "PLNA_UI_SMOKE_SEC, when set, is the window lifetime in seconds\n"
      << "(unless --ui-seconds is passed). Otherwise the window closes on\n"
      << "xdg_toplevel close or after 8 seconds.\n";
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
        std::cerr << "planogram: --ui-seconds needs a number\n";
        return false;
      }
      opt->ui_seconds_set = true;
      opt->ui_seconds = std::atoi(argv[++i]);
      if (opt->ui_seconds < 0) {
        std::cerr << "planogram: --ui-seconds must be >= 0\n";
        return false;
      }
    } else if (a == "--root" && i + 1 < argc) {
      opt->root = argv[++i];
    } else if (a == "--token" && i + 1 < argc) {
      opt->token = argv[++i];
    }
  }
  if (opt->token.empty()) {
    if (const char* env = std::getenv("PLNA_CAP_TOKEN")) opt->token = env;
  }
  return true;
}

bool EnvHeadless() {
  const char* env = std::getenv("PLNA_HEADLESS");
  return env != nullptr && env[0] != '\0' && env[0] != '0';
}

int UiLifetimeSeconds(const Options& opt) {
  if (opt.ui_seconds_set) return opt.ui_seconds;
  if (const char* env = std::getenv("PLNA_UI_SMOKE_SEC")) {
    if (env[0] != '\0') return std::max(0, std::atoi(env));
  }
  if (opt.ui_smoke) return 5;
  return 8;
}

std::int64_t RowCount(const plna::sdk::Result& q) {
  if (!q.ok || !q.body.contains("rows") || !q.body["rows"].is_array()) {
    return -1;
  }
  const auto& rows = q.body["rows"];
  if (rows.empty()) return 0;
  const auto& row = rows.front();
  if (row.contains("cnt")) return row["cnt"].get<std::int64_t>();
  if (row.contains("count")) return row["count"].get<std::int64_t>();
  return static_cast<std::int64_t>(rows.size());
}

std::optional<nlohmann::json> AisleForMinor(const nlohmann::json& rows, int minor) {
  if (!rows.is_array()) return std::nullopt;
  for (const auto& row : rows) {
    if (row.value("beacon_minor", 0) == minor) return row;
  }
  return std::nullopt;
}

double JsonNumber(const nlohmann::json& j, const char* key) {
  if (!j.contains(key) || !j[key].is_number()) return 0;
  return j[key].get<double>();
}

std::string FormatRssi(double v) {
  const double rounded = std::round(v);
  if (std::fabs(v - rounded) < 0.05) {
    return std::to_string(static_cast<long long>(rounded));
  }
  std::ostringstream oss;
  oss.setf(std::ios::fixed);
  oss.precision(1);
  oss << v;
  return oss.str();
}

std::string WifiLine(const PlanogramView& view) {
  if (!view.wifi_ok) return "wifi unavailable";
  if (!view.wifi_ssid.empty()) return "wifi " + view.wifi_ssid;
  if (!view.wifi_link.empty()) return "link " + view.wifi_link;
  return "wifi ok";
}

// Headless sync used by CI and by the UI (paint reads the same snapshot).
int SyncPlanogram(plna::sdk::Client& app, PlanogramView* view) {
  auto notify = app.Notify("Planogram", "Retail planogram active — syncing aisles");
  if (!notify.ok) {
    std::cerr << "notify failed: " << notify.error << "\n";
    return 1;
  }

  constexpr const char kSchema[] =
      "CREATE TABLE IF NOT EXISTS aisles ("
      "id INTEGER PRIMARY KEY, "
      "label TEXT NOT NULL, "
      "beacon_minor INTEGER NOT NULL UNIQUE)";

  auto schema = app.DataEnsureSchema(kSchema);
  if (!schema.ok) {
    std::cerr << "ensure_schema failed: " << schema.error << "\n";
    return 1;
  }

  auto count_q = app.DataQuery("SELECT COUNT(*) AS cnt FROM aisles");
  if (!count_q.ok) {
    std::cerr << "aisle count query failed: " << count_q.error << "\n";
    return 1;
  }

  const std::int64_t existing = RowCount(count_q);
  if (existing < 0) {
    std::cerr << "aisle count parse failed\n";
    return 1;
  }

  if (existing == 0) {
    for (const auto& seed : kDefaultAisles) {
      auto ins = app.DataExec(
          "INSERT INTO aisles(id, label, beacon_minor) "
          "VALUES(:id, :label, :beacon_minor)",
          {{"id", seed.id},
           {"label", seed.label},
           {"beacon_minor", seed.beacon_minor}});
      if (!ins.ok) {
        std::cerr << "seed aisle " << seed.id << " failed: " << ins.error << "\n";
        return 1;
      }
    }
    std::cout << "seeded " << std::size(kDefaultAisles) << " aisles\n";
  } else {
    std::cout << "aisles table has " << existing << " row(s)\n";
  }

  auto aisles_q =
      app.DataQuery("SELECT id, label, beacon_minor FROM aisles ORDER BY id");
  if (!aisles_q.ok) {
    std::cerr << "aisle list failed: " << aisles_q.error << "\n";
    return 1;
  }

  auto ble = app.BleNearest();
  if (!ble.ok) {
    std::cerr << "ble nearest failed: " << ble.error << "\n";
    return 1;
  }

  const nlohmann::json& nearest =
      ble.body.contains("nearest") ? ble.body["nearest"] : ble.body;
  const int minor = nearest.value("minor", 0);
  const std::string beacon_label = nearest.value("label", "");

  std::cout << "nearest beacon minor=" << minor << " rssi=" << nearest.value("rssi", 0)
            << " label=" << beacon_label << "\n";

  const auto& aisle_rows = aisles_q.body["rows"];
  if (aisle_rows.is_array()) {
    for (const auto& row : aisle_rows) {
      AisleRow item;
      item.id = row.value("id", 0);
      item.label = row.value("label", std::string{});
      item.beacon_minor = row.value("beacon_minor", 0);
      view->aisles.push_back(std::move(item));
    }
  }

  view->minor = minor;
  view->rssi = JsonNumber(nearest, "rssi");
  view->beacon_label = beacon_label;

  if (minor > 0) {
    nlohmann::json slots = {{"beacon_minor", minor}};
    if (auto mapped = AisleForMinor(aisle_rows, minor)) {
      const int aisle_id = mapped->value("id", 0);
      const std::string aisle_label = mapped->value("label", "");
      std::cout << "mapped aisle id=" << aisle_id << " \"" << aisle_label << "\"\n";
      slots["aisle"] = aisle_id;
      slots["label"] = aisle_label;
      view->mapped = true;
      view->aisle_id = aisle_id;
      view->aisle_label = aisle_label;
    } else {
      std::cout << "no DB row for minor " << minor
                << " (beacon label \"" << beacon_label << "\")\n";
      if (!beacon_label.empty()) slots["label"] = beacon_label;
    }

    const int aisle_slot = slots.value("aisle", minor);
    const std::string transcript =
        "open planogram aisle " + std::to_string(aisle_slot);
    auto voice =
        app.VoicePushIntent(transcript, "plna.intent.planogram.open", slots);
    if (!voice.ok) {
      std::cerr << "voice push_intent failed: " << voice.error << "\n";
      return 1;
    }
    std::cout << "voice intent ok: " << voice.body.dump() << "\n";
  } else {
    std::cout << "no nearest beacon minor — skip voice intent\n";
  }

  auto wifi = app.WifiStatus();
  if (wifi.ok) {
    std::cout << "wifi: " << wifi.body.dump() << "\n";
    view->wifi_ok = true;
    view->wifi_ssid = wifi.body.value("active_ssid", "");
    view->wifi_link = wifi.body.value("link", "");
  }

  std::cout << "planogram OK\n";
  return 0;
}

void DrawGlassPanel(cairo_t* cr, double x, double y, double w, double h,
                    double alpha) {
  if (w < 8 || h < 8) return;
  cairo_new_path(cr);
  const double r = std::min(18.0, std::min(w, h) / 4.0);
  cairo_move_to(cr, x + r, y);
  cairo_line_to(cr, x + w - r, y);
  cairo_arc(cr, x + w - r, y + r, r, -kPi / 2, 0);
  cairo_line_to(cr, x + w, y + h - r);
  cairo_arc(cr, x + w - r, y + h - r, r, 0, kPi / 2);
  cairo_line_to(cr, x + r, y + h);
  cairo_arc(cr, x + r, y + h - r, r, kPi / 2, kPi);
  cairo_line_to(cr, x, y + r);
  cairo_arc(cr, x + r, y + r, r, kPi, 3 * kPi / 2);
  cairo_close_path(cr);
  cairo_set_source_rgba(cr, 0.12, 0.16, 0.22, alpha);
  cairo_fill_preserve(cr);
  cairo_set_source_rgba(cr, kNeonR, kNeonG, kNeonB, 0.45);
  cairo_set_line_width(cr, 1.5);
  cairo_stroke(cr);
}

void DrawKv(cairo_t* cr, double x, double y, const char* key, const std::string& val) {
  cairo_set_source_rgb(cr, 0.55, 0.78, 0.62);
  cairo_move_to(cr, x, y);
  cairo_show_text(cr, key);
  cairo_set_source_rgb(cr, 0.93, 0.96, 0.94);
  cairo_move_to(cr, x + 150, y);
  cairo_show_text(cr, val.c_str());
}

bool EnsureBuffer(App& a) {
  if (a.width < 64 || a.height < 64) return false;
  if (a.buffer && a.pixels && a.buf_w == a.width && a.buf_h == a.height) return true;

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
  const int fd = ::memfd_create("planogram", MFD_CLOEXEC);
  if (fd < 0) {
    std::cerr << "planogram: memfd_create failed\n";
    return false;
  }
  if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
    ::close(fd);
    std::cerr << "planogram: ftruncate failed\n";
    return false;
  }
  void* data = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (data == MAP_FAILED) {
    ::close(fd);
    std::cerr << "planogram: mmap failed\n";
    return false;
  }

  wl_shm_pool* pool = wl_shm_create_pool(a.shm, fd, static_cast<int32_t>(size));
  ::close(fd);
  a.buffer = wl_shm_pool_create_buffer(pool, 0, a.width, a.height, stride,
                                       WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);
  a.pixels = data;
  a.pixels_size = size;
  a.buf_w = a.width;
  a.buf_h = a.height;
  return a.buffer != nullptr;
}

void Paint(App& a) {
  if (!a.view || !EnsureBuffer(a)) return;
  const PlanogramView& view = *a.view;
  // Nested compositor configures 640x400; a kiosk host may use ~720x1280.
  const bool tall = a.height >= 800;
  const double margin = tall ? 32.0 : 16.0;
  const double panel_w = std::max(48.0, static_cast<double>(a.width) - margin * 2.0);
  const double section = tall ? 20.0 : 15.0;
  const double body = tall ? 17.0 : 13.0;
  const double row_step = tall ? 34.0 : 22.0;
  const double kv_step = tall ? 32.0 : 20.0;
  const double status_h = tall ? 44.0 : 30.0;
  const double gap = tall ? 14.0 : 8.0;
  const double title_dy = tall ? 32.0 : 20.0;
  const double aisle_head = title_dy + (tall ? 18.0 : 16.0);
  const double beacon_head = title_dy + (tall ? 16.0 : 14.0);

  cairo_surface_t* cs = cairo_image_surface_create_for_data(
      static_cast<unsigned char*>(a.pixels), CAIRO_FORMAT_ARGB32, a.width, a.height,
      a.width * 4);
  cairo_t* cr = cairo_create(cs);

  cairo_set_operator(cr, CAIRO_OPERATOR_SOURCE);
  cairo_set_source_rgb(cr, kBgR, kBgG, kBgB);
  cairo_paint(cr);
  cairo_set_operator(cr, CAIRO_OPERATOR_OVER);

  cairo_set_source_rgba(cr, kNeonR, kNeonG, kNeonB, 0.08);
  cairo_set_line_width(cr, 1.0);
  const int grid = tall ? 36 : 28;
  for (int x = 0; x < a.width; x += grid) {
    cairo_move_to(cr, x, 0);
    cairo_line_to(cr, x, a.height);
  }
  for (int y = 0; y < a.height; y += grid) {
    cairo_move_to(cr, 0, y);
    cairo_line_to(cr, a.width, y);
  }
  cairo_stroke(cr);

  const double brand_y = tall ? 64.0 : 30.0;
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, tall ? 42.0 : 24.0);
  cairo_set_source_rgb(cr, kNeonR, kNeonG, kNeonB);
  cairo_move_to(cr, margin, brand_y);
  cairo_show_text(cr, "PLNA");

  cairo_set_source_rgb(cr, 0.93, 0.96, 0.98);
  cairo_set_font_size(cr, tall ? 28.0 : 18.0);
  cairo_move_to(cr, margin + (tall ? 140.0 : 84.0), brand_y);
  cairo_show_text(cr, "Planogram");

  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
  cairo_set_font_size(cr, tall ? 15.0 : 12.0);
  cairo_set_source_rgb(cr, 0.72, 0.90, 0.74);
  cairo_move_to(cr, margin, tall ? 96.0 : 50.0);
  cairo_show_text(cr, "Security by digopstem/devopstem  ·  glass_neon");

  double y = tall ? 118.0 : 62.0;
  if (tall) {
    cairo_set_font_size(cr, 13);
    cairo_set_source_rgb(cr, 0.45, 0.58, 0.50);
    cairo_move_to(cr, margin, 118);
    cairo_show_text(cr, "com.plna.retail.planogram");
    y = 146;
  }

  const double status_top =
      static_cast<double>(a.height) - status_h - (tall ? 16.0 : 8.0);
  const double panels_bottom = status_top - gap;
  const double beacon_h = beacon_head + kv_step * 4.0 + (tall ? 10.0 : 6.0);
  auto AisleHeight = [&](int rows) {
    return aisle_head + row_step * static_cast<double>(std::max(rows, 1)) +
           (tall ? 8.0 : 4.0);
  };

  int shown = std::min(static_cast<int>(view.aisles.size()), tall ? 12 : 8);
  while (shown > 1 && y + AisleHeight(shown) + gap + beacon_h > panels_bottom) {
    --shown;
  }
  double aisle_h = AisleHeight(view.aisles.empty() ? 1 : std::max(shown, 1));
  double beacon_draw = beacon_h;
  if (y + aisle_h + gap + beacon_draw > panels_bottom) {
    const double avail = std::max(80.0, panels_bottom - y);
    aisle_h = std::min(aisle_h, avail * 0.46);
    beacon_draw = std::max(72.0, panels_bottom - y - aisle_h - gap);
  }
  const int row_cap = std::max(
      0, static_cast<int>((aisle_h - aisle_head) / row_step));
  shown = std::min(shown, row_cap);

  DrawGlassPanel(cr, margin, y, panel_w, aisle_h, 0.55);
  cairo_set_source_rgb(cr, kNeonR, kNeonG, kNeonB);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, section);
  cairo_move_to(cr, margin + 16, y + title_dy);
  cairo_show_text(cr, "Aisles");

  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
  cairo_set_font_size(cr, body);
  if (view.aisles.empty() || shown == 0) {
    cairo_set_source_rgb(cr, 0.75, 0.82, 0.78);
    cairo_move_to(cr, margin + 16, y + aisle_head);
    cairo_show_text(cr, view.aisles.empty() ? "(none)" : "(list clipped)");
  } else {
    double row_y = y + aisle_head;
    for (int i = 0; i < shown; ++i) {
      const AisleRow& aisle = view.aisles[static_cast<size_t>(i)];
      const bool hit = view.minor > 0 && aisle.beacon_minor == view.minor;
      if (hit) {
        cairo_set_source_rgba(cr, kNeonR, kNeonG, kNeonB, 0.16);
        cairo_rectangle(cr, margin + 10, row_y - (tall ? 20.0 : 14.0), panel_w - 20,
                        tall ? 28.0 : 20.0);
        cairo_fill(cr);
      }
      cairo_set_source_rgb(cr, hit ? kNeonR : 0.40, hit ? kNeonG : 0.48,
                           hit ? kNeonB : 0.42);
      cairo_arc(cr, margin + 22, row_y - 4, tall ? 5.5 : 4.0, 0, 2 * kPi);
      cairo_fill(cr);

      const std::string line = std::to_string(aisle.id) + "   " + aisle.label +
                               "    minor " + std::to_string(aisle.beacon_minor);
      cairo_set_source_rgb(cr, hit ? kNeonR : 0.90, hit ? kNeonG : 0.94,
                           hit ? kNeonB : 0.92);
      cairo_move_to(cr, margin + 34, row_y);
      cairo_show_text(cr, line.c_str());
      row_y += row_step;
    }
  }

  y += aisle_h + gap;
  DrawGlassPanel(cr, margin, y, panel_w, beacon_draw, 0.52);
  cairo_set_source_rgb(cr, kNeonR, kNeonG, kNeonB);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, section);
  cairo_move_to(cr, margin + 16, y + title_dy);
  cairo_show_text(cr, "Nearest beacon");

  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
  cairo_set_font_size(cr, body);
  const std::string minor_s = view.minor > 0 ? std::to_string(view.minor) : "none";
  const std::string rssi_s = view.minor > 0 ? FormatRssi(view.rssi) : "-";
  const std::string label_s = view.beacon_label.empty() ? "-" : view.beacon_label;
  std::string aisle_s = "-";
  if (view.mapped) {
    aisle_s = std::to_string(view.aisle_id) + "  " + view.aisle_label;
  } else if (view.minor > 0) {
    aisle_s = "unmapped";
  }
  const double kv_x = margin + 16;
  double kv_y = y + beacon_head;
  const double kv_limit = y + beacon_draw - 8;
  auto kv = [&](const char* key, const std::string& val) {
    if (kv_y > kv_limit) return;
    DrawKv(cr, kv_x, kv_y, key, val);
    kv_y += kv_step;
  };
  kv("minor", minor_s);
  kv("rssi", rssi_s);
  kv("label", label_s);
  kv("aisle", aisle_s);

  DrawGlassPanel(cr, margin, status_top, panel_w, status_h, 0.48);
  cairo_set_font_size(cr, tall ? 16.0 : 13.0);
  cairo_set_source_rgb(cr, 0.82, 0.95, 0.84);
  cairo_move_to(cr, margin + 16, status_top + (tall ? 28.0 : 20.0));
  cairo_show_text(cr, WifiLine(view).c_str());

  cairo_surface_flush(cs);
  cairo_destroy(cr);
  cairo_surface_destroy(cs);

  auto* px = static_cast<std::uint32_t*>(a.pixels);
  const int count = a.width * a.height;
  for (int i = 0; i < count; ++i) px[i] |= 0xff000000u;

  wl_surface_attach(a.surface, a.buffer, 0, 0);
  wl_surface_damage(a.surface, 0, 0, a.width, a.height);
  wl_surface_commit(a.surface);
  if (!a.painted_once) {
    a.painted_once = true;
    std::cout << "planogram: painted " << a.width << "x" << a.height << "\n";
  }
}

void RegistryGlobal(void* data, wl_registry* reg, uint32_t name, const char* iface,
                    uint32_t ver) {
  auto* a = static_cast<App*>(data);
  (void)ver;
  if (std::strcmp(iface, "wl_compositor") == 0) {
    a->compositor = static_cast<wl_compositor*>(
        wl_registry_bind(reg, name, &wl_compositor_interface, 4));
  } else if (std::strcmp(iface, "wl_shm") == 0) {
    a->shm = static_cast<wl_shm*>(wl_registry_bind(reg, name, &wl_shm_interface, 1));
  } else if (std::strcmp(iface, "xdg_wm_base") == 0) {
    a->wm = static_cast<xdg_wm_base*>(
        wl_registry_bind(reg, name, &xdg_wm_base_interface, 1));
  }
}
void RegistryRemove(void*, wl_registry*, uint32_t) {}
const wl_registry_listener kReg = {RegistryGlobal, RegistryRemove};

void WmPing(void*, xdg_wm_base* wm, uint32_t serial) { xdg_wm_base_pong(wm, serial); }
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
  if (w > 0 && w <= 4096) a->width = w;
  if (h > 0 && h <= 4096) a->height = h;
}
void TopClose(void* data, xdg_toplevel*) { static_cast<App*>(data)->running = false; }
void TopBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void TopCaps(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kTop = {TopConfigure, TopClose, TopBounds, TopCaps};

void MaybeCreateWindow(App& a) {
  if (a.surface || !a.compositor || !a.shm || !a.wm) return;
  xdg_wm_base_add_listener(a.wm, &kWm, &a);
  a.surface = wl_compositor_create_surface(a.compositor);
  a.xdg = xdg_wm_base_get_xdg_surface(a.wm, a.surface);
  xdg_surface_add_listener(a.xdg, &kXdg, &a);
  a.top = xdg_surface_get_toplevel(a.xdg);
  xdg_toplevel_add_listener(a.top, &kTop, &a);
  xdg_toplevel_set_title(a.top, "PLNA Planogram");
  xdg_toplevel_set_app_id(a.top, "com.plna.retail.planogram");
  wl_surface_commit(a.surface);
}

void DestroyApp(App& a) {
  if (a.buffer) wl_buffer_destroy(a.buffer);
  a.buffer = nullptr;
  if (a.pixels && a.pixels_size) ::munmap(a.pixels, a.pixels_size);
  a.pixels = nullptr;
  a.pixels_size = 0;
  if (a.display) {
    wl_display_flush(a.display);
    wl_display_disconnect(a.display);
  }
  a.display = nullptr;
}

int RunUi(const PlanogramView& view, int seconds) {
  App app;
  app.view = &view;
  app.display = wl_display_connect(nullptr);
  if (!app.display) {
    const char* name = std::getenv("WAYLAND_DISPLAY");
    std::cerr << "planogram: cannot connect Wayland ("
              << (name ? name : "unset") << ")\n";
    return 1;
  }

  const char* name = std::getenv("WAYLAND_DISPLAY");
  std::cout << "planogram: wayland " << (name ? name : "") << " window " << app.width
            << "x" << app.height << " for " << seconds << "s\n";

  app.registry = wl_display_get_registry(app.display);
  wl_registry_add_listener(app.registry, &kReg, &app);

  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
  bool timed_out = false;
  bool failed = false;

  while (app.running && !failed) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      timed_out = true;
      break;
    }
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
    if (failed) break;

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

  const int rc = (failed && app.running && !timed_out && !app.configured) ? 1 : 0;
  DestroyApp(app);
  return rc;
}

}  // namespace

// com.plna.retail.planogram — retail planogram (v0.15 Wayland glass UI).
int main(int argc, char** argv) {
  Options opt;
  if (!ParseArgs(argc, argv, &opt)) return 2;
  if (opt.help) {
    PrintHelp();
    return 0;
  }
  if (opt.token.empty()) {
    std::cerr << "planogram: needs --token or PLNA_CAP_TOKEN\n";
    return 2;
  }

  plna::sdk::Client app(opt.root, opt.token);
  std::cout << "planogram plna-sdk " << plna::sdk::Client::Version() << "\n";

  PlanogramView view;
  const int sync = SyncPlanogram(app, &view);
  if (sync != 0) return sync;

  const char* wl = std::getenv("WAYLAND_DISPLAY");
  const bool have_wl = wl != nullptr && wl[0] != '\0';
  const bool headless = opt.headless || EnvHeadless();
  if (headless || !have_wl) {
    if (!headless && !have_wl) {
      std::cout << "no WAYLAND_DISPLAY — headless\n";
    }
    return 0;
  }

  return RunUi(view, UiLifetimeSeconds(opt));
}
