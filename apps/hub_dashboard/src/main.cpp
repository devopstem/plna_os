// com.plna.hub.dashboard — site hub enroll mint/list UI (ADR-011).
// Security by devopstem. No raw sockets/HW: forks allowlisted plna-enroll only.
#include <cairo/cairo.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wayland-client.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace fs = std::filesystem;

namespace {

constexpr int kW = 960;
constexpr int kH = 640;

struct Options {
  std::string enrolls_dir = "data/hub/enrolls";
  std::string enroll_bin;  // absolute only (PLNA_ENROLL_BIN / --enroll-bin)
  std::string hub_priv;
  std::string hub_id = "site-hub-1";
  std::string hub_ipv4 = "192.168.1.10";
  int hub_port = 8443;
  std::string role = "club.room";
  std::string site = "demo-site";
  std::string scope = "room-1";
  std::string name = "Room 1";
  bool headless_list = false;
  bool headless_mint = false;
};

struct State {
  Options opt;
  std::vector<std::string> profiles;
  std::string status = "Hub dashboard — mint / list enroll (ADR-011)";
  int selected = 0;

  wl_display* display = nullptr;
  wl_registry* registry = nullptr;
  wl_compositor* compositor = nullptr;
  wl_shm* shm = nullptr;
  xdg_wm_base* wm_base = nullptr;
  wl_surface* surface = nullptr;
  xdg_surface* xdg_surf = nullptr;
  xdg_toplevel* toplevel = nullptr;
  wl_seat* seat = nullptr;
  wl_pointer* pointer = nullptr;
  wl_buffer* buffer = nullptr;
  void* pixels = nullptr;
  size_t buf_size = 0;
  int width = kW;
  int height = kH;
  bool running = true;
  bool configured = false;
  bool dirty = true;
  double px = 0;
  double py = 0;
};

int RunEnroll(std::vector<std::string> argv) {
  if (argv.empty() || argv[0].empty() || argv[0][0] != '/' ||
      argv[0].find("..") != std::string::npos) {
    return 127;
  }
  if (::access(argv[0].c_str(), X_OK) != 0) return 127;
  const pid_t pid = ::fork();
  if (pid < 0) return 127;
  if (pid == 0) {
    std::vector<char*> av;
    av.reserve(argv.size() + 1);
    for (auto& s : argv) av.push_back(s.data());
    av.push_back(nullptr);
    ::execv(av[0], av.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0 || !WIFEXITED(st)) return 127;
  return WEXITSTATUS(st);
}

void RefreshList(State& st) {
  st.profiles.clear();
  std::error_code ec;
  if (!fs::is_directory(st.opt.enrolls_dir, ec)) {
    fs::create_directories(st.opt.enrolls_dir, ec);
  }
  for (const auto& e : fs::directory_iterator(st.opt.enrolls_dir, ec)) {
    if (!e.is_regular_file()) continue;
    if (e.path().extension() == ".json") st.profiles.push_back(e.path().filename().string());
  }
  std::sort(st.profiles.begin(), st.profiles.end());
  if (st.selected >= static_cast<int>(st.profiles.size())) st.selected = 0;
}

bool HubPrivPathOk(const std::string& priv_path, std::string* why) {
  static constexpr const char* kPrefix = "/data/hub/keys/";
  if (priv_path.size() <= std::strlen(kPrefix) ||
      priv_path.compare(0, std::strlen(kPrefix), kPrefix) != 0) {
    if (why) *why = "DENIED: hub priv must start with /data/hub/keys/";
    return false;
  }
  if (priv_path.find("..") != std::string::npos) {
    if (why) *why = "DENIED: hub priv path";
    return false;
  }
  const int fd = ::open(priv_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    if (why) *why = "DENIED: hub priv open";
    return false;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 32) {
    ::close(fd);
    if (why) *why = "DENIED: hub priv not 32-byte regular file";
    return false;
  }
  if ((st.st_mode & 077) != 0) {
    ::close(fd);
    if (why) *why = "DENIED: hub priv mode must be 0600";
    return false;
  }
  ::close(fd);
  return true;
}

bool MintProfile(State& st) {
  if (const char* e = std::getenv("PLNA_HUB_PRIV")) {
    if (*e) st.opt.hub_priv = e;
  }
  std::string why;
  if (!HubPrivPathOk(st.opt.hub_priv, &why)) {
    st.status = why;
    return false;
  }
  if (!fs::exists(st.opt.enroll_bin)) {
    st.status = "DENIED: plna-enroll missing";
    return false;
  }
  fs::create_directories(st.opt.enrolls_dir);
  if (st.opt.scope.find('/') != std::string::npos ||
      st.opt.scope.find("..") != std::string::npos ||
      st.opt.role.find('/') != std::string::npos ||
      st.opt.role.find("..") != std::string::npos) {
    st.status = "DENIED: bad scope/role";
    return false;
  }
  const auto out =
      fs::path(st.opt.enrolls_dir) /
      (st.opt.scope + "-" + st.opt.role + ".json");
  const auto exp = std::to_string(
      static_cast<long long>(::time(nullptr)) + 7 * 24 * 3600);
  std::vector<std::string> cmd = {
      st.opt.enroll_bin,
      "mint",
      "--role",
      st.opt.role,
      "--site",
      st.opt.site,
      "--scope",
      st.opt.scope,
      "--name",
      st.opt.name,
      "--exp",
      exp,
      "--priv",
      st.opt.hub_priv,
      "-o",
      out.string(),
      "--hub-id",
      st.opt.hub_id,
      "--hub-ipv4",
      st.opt.hub_ipv4,
      "--hub-port",
      std::to_string(st.opt.hub_port),
  };
  const int rc = RunEnroll(cmd);
  if (rc != 0) {
    st.status = "DENIED: mint failed rc=" + std::to_string(rc);
    return false;
  }
  st.status = "minted " + out.filename().string();
  RefreshList(st);
  return true;
}

void Paint(State& st) {
  if (!st.pixels || st.width < 64 || st.height < 64) return;
  cairo_surface_t* cs = cairo_image_surface_create_for_data(
      static_cast<unsigned char*>(st.pixels), CAIRO_FORMAT_ARGB32, st.width,
      st.height, st.width * 4);
  cairo_t* cr = cairo_create(cs);
  cairo_set_source_rgb(cr, 0.027, 0.039, 0.059);
  cairo_paint(cr);

  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_set_font_size(cr, 22);
  cairo_move_to(cr, 24, 40);
  cairo_show_text(cr, "PLNA Hub Dashboard");
  cairo_set_source_rgb(cr, 0.85, 0.9, 0.85);
  cairo_set_font_size(cr, 13);
  cairo_move_to(cr, 24, 64);
  cairo_show_text(cr, st.status.c_str());

  cairo_move_to(cr, 24, 100);
  cairo_show_text(cr, "Enroll profiles:");
  for (size_t i = 0; i < st.profiles.size() && i < 12; ++i) {
    const double y = 130 + static_cast<double>(i) * 28;
    if (static_cast<int>(i) == st.selected) {
      cairo_rectangle(cr, 24, y - 18, 420, 26);
      cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.25);
      cairo_fill(cr);
    }
    cairo_set_source_rgb(cr, 0.9, 0.95, 0.9);
    cairo_move_to(cr, 32, y);
    cairo_show_text(cr, st.profiles[i].c_str());
  }

  // Mint button
  cairo_rectangle(cr, 480, 120, 200, 48);
  cairo_set_source_rgba(cr, 0.22, 1.0, 0.08, 0.4);
  cairo_fill(cr);
  cairo_set_source_rgb(cr, 0.05, 0.1, 0.05);
  cairo_set_font_size(cr, 16);
  cairo_move_to(cr, 540, 150);
  cairo_show_text(cr, "MINT");

  cairo_set_source_rgb(cr, 0.8, 0.85, 0.8);
  cairo_set_font_size(cr, 13);
  const std::string meta = "role=" + st.opt.role + "  scope=" + st.opt.scope +
                           "  hub=" + st.opt.hub_ipv4 + ":" +
                           std::to_string(st.opt.hub_port);
  cairo_move_to(cr, 480, 200);
  cairo_show_text(cr, meta.c_str());
  cairo_move_to(cr, 480, 230);
  cairo_show_text(cr, "Tap MINT → plna-enroll (no raw net)");

  cairo_destroy(cr);
  cairo_surface_destroy(cs);
  st.dirty = false;
}

void EnsureBuffer(State& st) {
  if (st.buffer) {
    wl_buffer_destroy(st.buffer);
    st.buffer = nullptr;
    if (st.pixels) {
      ::munmap(st.pixels, st.buf_size);
      st.pixels = nullptr;
    }
  }
  st.buf_size = static_cast<size_t>(st.width) * static_cast<size_t>(st.height) * 4;
  const int fd = ::memfd_create("hub-dash", MFD_CLOEXEC);
  if (fd < 0) return;
  if (::ftruncate(fd, static_cast<off_t>(st.buf_size)) < 0) {
    ::close(fd);
    return;
  }
  st.pixels = ::mmap(nullptr, st.buf_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (st.pixels == MAP_FAILED) {
    st.pixels = nullptr;
    ::close(fd);
    return;
  }
  wl_shm_pool* pool = wl_shm_create_pool(st.shm, fd, static_cast<int32_t>(st.buf_size));
  ::close(fd);
  st.buffer = wl_shm_pool_create_buffer(pool, 0, st.width, st.height, st.width * 4,
                                       WL_SHM_FORMAT_ARGB8888);
  wl_shm_pool_destroy(pool);
}

void Commit(State& st) {
  if (!st.configured) return;
  EnsureBuffer(st);
  Paint(st);
  if (!st.buffer) return;
  wl_surface_attach(st.surface, st.buffer, 0, 0);
  wl_surface_damage(st.surface, 0, 0, st.width, st.height);
  wl_surface_commit(st.surface);
}

void PointerMotion(void* data, wl_pointer*, uint32_t, wl_fixed_t sx,
                   wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->px = wl_fixed_to_double(sx);
  st->py = wl_fixed_to_double(sy);
}
void PointerButton(void* data, wl_pointer*, uint32_t, uint32_t, uint32_t button,
                   uint32_t state) {
  auto* st = static_cast<State*>(data);
  if (button != 0x110u || state != WL_POINTER_BUTTON_STATE_PRESSED) return;
  if (st->px >= 480 && st->px <= 680 && st->py >= 120 && st->py <= 168) {
    MintProfile(*st);
    st->dirty = true;
    Commit(*st);
    return;
  }
  for (size_t i = 0; i < st->profiles.size() && i < 12; ++i) {
    const double y = 130 + static_cast<double>(i) * 28;
    if (st->py >= y - 18 && st->py <= y + 8 && st->px >= 24 && st->px <= 444) {
      st->selected = static_cast<int>(i);
      st->status = "selected " + st->profiles[i];
      st->dirty = true;
      Commit(*st);
      return;
    }
  }
}
void PointerEnter(void* data, wl_pointer*, uint32_t, wl_surface*, wl_fixed_t sx,
                  wl_fixed_t sy) {
  auto* st = static_cast<State*>(data);
  st->px = wl_fixed_to_double(sx);
  st->py = wl_fixed_to_double(sy);
}
void PointerLeave(void*, wl_pointer*, uint32_t, wl_surface*) {}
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

void SeatCaps(void* data, wl_seat* seat, uint32_t caps) {
  auto* st = static_cast<State*>(data);
  if ((caps & WL_SEAT_CAPABILITY_POINTER) && !st->pointer) {
    st->pointer = wl_seat_get_pointer(seat);
    wl_pointer_add_listener(st->pointer, &kPointerListener, st);
  }
}
void SeatName(void*, wl_seat*, const char*) {}
const wl_seat_listener kSeatListener = {SeatCaps, SeatName};

void RegistryGlobal(void* data, wl_registry* registry, uint32_t name,
                    const char* iface, uint32_t version) {
  (void)version;
  auto* st = static_cast<State*>(data);
  if (std::strcmp(iface, "wl_compositor") == 0) {
    st->compositor = static_cast<wl_compositor*>(
        wl_registry_bind(registry, name, &wl_compositor_interface, 4));
  } else if (std::strcmp(iface, "wl_shm") == 0) {
    st->shm = static_cast<wl_shm*>(
        wl_registry_bind(registry, name, &wl_shm_interface, 1));
  } else if (std::strcmp(iface, "xdg_wm_base") == 0) {
    st->wm_base = static_cast<xdg_wm_base*>(
        wl_registry_bind(registry, name, &xdg_wm_base_interface, 1));
  } else if (std::strcmp(iface, "wl_seat") == 0) {
    st->seat = static_cast<wl_seat*>(wl_registry_bind(
        registry, name, &wl_seat_interface, version >= 5 ? 5 : version));
    wl_seat_add_listener(st->seat, &kSeatListener, st);
  }
}
void RegistryRemove(void*, wl_registry*, uint32_t) {}
const wl_registry_listener kRegistryListener = {RegistryGlobal, RegistryRemove};

void XdgPing(void*, xdg_wm_base* wm, uint32_t serial) { xdg_wm_base_pong(wm, serial); }
const xdg_wm_base_listener kWmListener = {XdgPing};

void XdgConfigure(void* data, xdg_surface* surf, uint32_t serial) {
  auto* st = static_cast<State*>(data);
  xdg_surface_ack_configure(surf, serial);
  st->configured = true;
  Commit(*st);
}
const xdg_surface_listener kXdgSurfListener = {XdgConfigure};

void TopConfigure(void* data, xdg_toplevel*, int32_t w, int32_t h, wl_array*) {
  auto* st = static_cast<State*>(data);
  if (w > 0) st->width = w;
  if (h > 0) st->height = h;
}
void TopClose(void* data, xdg_toplevel*) {
  static_cast<State*>(data)->running = false;
}
void TopBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
void TopCaps(void*, xdg_toplevel*, wl_array*) {}
const xdg_toplevel_listener kTopListener = {TopConfigure, TopClose, TopBounds,
                                            TopCaps};

}  // namespace

int main(int argc, char** argv) {
  State st;
  if (const char* e = std::getenv("PLNA_ENROLL_BIN")) st.opt.enroll_bin = e;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--enrolls-dir" && i + 1 < argc) st.opt.enrolls_dir = argv[++i];
    else if (a == "--enroll-bin" && i + 1 < argc) st.opt.enroll_bin = argv[++i];
    else if (a == "--hub-priv" && i + 1 < argc) st.opt.hub_priv = argv[++i];
    else if (a == "--hub-id" && i + 1 < argc) st.opt.hub_id = argv[++i];
    else if (a == "--hub-ipv4" && i + 1 < argc) st.opt.hub_ipv4 = argv[++i];
    else if (a == "--hub-port" && i + 1 < argc) st.opt.hub_port = std::stoi(argv[++i]);
    else if (a == "--role" && i + 1 < argc) st.opt.role = argv[++i];
    else if (a == "--site" && i + 1 < argc) st.opt.site = argv[++i];
    else if (a == "--scope" && i + 1 < argc) st.opt.scope = argv[++i];
    else if (a == "--name" && i + 1 < argc) st.opt.name = argv[++i];
    else if (a == "--list") st.opt.headless_list = true;
    else if (a == "--mint") st.opt.headless_mint = true;
    else if (a == "--help") {
      std::cerr
          << "hub-dashboard — mint/list enroll profiles (site.hub)\n"
          << "  hub-dashboard --list --enrolls-dir <dir>\n"
          << "  hub-dashboard --mint --hub-priv <seed> --enrolls-dir <dir> ...\n"
          << "  hub-dashboard --wayland (default when WAYLAND_DISPLAY set)\n"
          << "Forks plna-enroll only — no sockets from this app.\n";
      return 0;
    }
  }

  RefreshList(st);

  if (st.opt.headless_list) {
    for (const auto& p : st.profiles) std::cout << p << "\n";
    std::cout << "count=" << st.profiles.size() << "\n";
    return 0;
  }
  if (st.opt.headless_mint) {
    return MintProfile(st) ? 0 : 1;
  }

  st.display = wl_display_connect(nullptr);
  if (!st.display) {
    std::cerr << "hub-dashboard: no Wayland display (use --list/--mint)\n";
    return 1;
  }
  st.registry = wl_display_get_registry(st.display);
  wl_registry_add_listener(st.registry, &kRegistryListener, &st);
  wl_display_roundtrip(st.display);
  if (!st.compositor || !st.shm || !st.wm_base) {
    std::cerr << "hub-dashboard: missing Wayland globals\n";
    return 1;
  }
  xdg_wm_base_add_listener(st.wm_base, &kWmListener, &st);
  st.surface = wl_compositor_create_surface(st.compositor);
  st.xdg_surf = xdg_wm_base_get_xdg_surface(st.wm_base, st.surface);
  xdg_surface_add_listener(st.xdg_surf, &kXdgSurfListener, &st);
  st.toplevel = xdg_surface_get_toplevel(st.xdg_surf);
  xdg_toplevel_add_listener(st.toplevel, &kTopListener, &st);
  xdg_toplevel_set_title(st.toplevel, "PLNA Hub Dashboard");
  xdg_toplevel_set_app_id(st.toplevel, "com.plna.hub.dashboard");
  wl_surface_commit(st.surface);

  const int fd = wl_display_get_fd(st.display);
  while (st.running) {
    while (wl_display_prepare_read(st.display) != 0) {
      if (wl_display_dispatch_pending(st.display) < 0) {
        st.running = false;
        break;
      }
    }
    wl_display_flush(st.display);
    pollfd pfd{fd, POLLIN, 0};
    if (::poll(&pfd, 1, 100) < 0) break;
    if (pfd.revents & POLLIN) {
      wl_display_read_events(st.display);
      if (wl_display_dispatch_pending(st.display) < 0) break;
    } else {
      wl_display_cancel_read(st.display);
    }
  }
  return 0;
}
