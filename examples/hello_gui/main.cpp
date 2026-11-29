// Minimal PLNA GUI app — connects to nested compositor (WAYLAND_DISPLAY=plna-0).
#include <cairo/cairo.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

#include <cstring>
#include <iostream>
#include <string>

#include "xdg-shell-client-protocol.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

struct App {
  wl_display* display = nullptr;
  wl_compositor* compositor = nullptr;
  wl_shm* shm = nullptr;
  xdg_wm_base* wm = nullptr;
  wl_surface* surface = nullptr;
  xdg_surface* xdg = nullptr;
  xdg_toplevel* top = nullptr;
  int width = 640;
  int height = 400;
  bool running = true;
  bool configured = false;
};

static void RegistryGlobal(void* data, wl_registry* reg, uint32_t name,
                           const char* iface, uint32_t ver) {
  auto* a = static_cast<App*>(data);
  if (std::strcmp(iface, "wl_compositor") == 0)
    a->compositor = static_cast<wl_compositor*>(
        wl_registry_bind(reg, name, &wl_compositor_interface, 4));
  else if (std::strcmp(iface, "wl_shm") == 0)
    a->shm =
        static_cast<wl_shm*>(wl_registry_bind(reg, name, &wl_shm_interface, 1));
  else if (std::strcmp(iface, "xdg_wm_base") == 0)
    a->wm = static_cast<xdg_wm_base*>(
        wl_registry_bind(reg, name, &xdg_wm_base_interface, 1));
}
static void RegistryRemove(void*, wl_registry*, uint32_t) {}
static const wl_registry_listener kReg = {RegistryGlobal, RegistryRemove};

static void WmPing(void*, xdg_wm_base* wm, uint32_t serial) {
  xdg_wm_base_pong(wm, serial);
}
static const xdg_wm_base_listener kWm = {WmPing};

static void Paint(App& a) {
  const int stride = a.width * 4;
  const int size = stride * a.height;
  const int fd = ::memfd_create("hello-gui", MFD_CLOEXEC);
  if (fd < 0) return;
  ::ftruncate(fd, size);
  void* data = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  wl_shm_pool* pool = wl_shm_create_pool(a.shm, fd, size);
  ::close(fd);
  wl_buffer* buf = wl_shm_pool_create_buffer(pool, 0, a.width, a.height, stride,
                                             WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);

  cairo_surface_t* cs = cairo_image_surface_create_for_data(
      static_cast<unsigned char*>(data), CAIRO_FORMAT_ARGB32, a.width, a.height,
      stride);
  cairo_t* cr = cairo_create(cs);
  cairo_set_source_rgb(cr, 0.05, 0.07, 0.1);
  cairo_paint(cr);
  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                         CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 36);
  cairo_move_to(cr, 40, 80);
  cairo_show_text(cr, "Hello from PLNA app");
  cairo_set_font_size(cr, 16);
  cairo_set_source_rgb(cr, 0.8, 0.9, 0.85);
  cairo_move_to(cr, 40, 120);
  cairo_show_text(cr, "Running inside nested compositor (plna-0)");
  cairo_set_source_rgba(cr, 0.12, 0.16, 0.22, 0.8);
  cairo_rectangle(cr, 40, 160, a.width - 80, 160);
  cairo_fill_preserve(cr);
  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_stroke(cr);
  cairo_move_to(cr, 60, 210);
  cairo_show_text(cr, "com.plna.demo.hello_gui");
  cairo_destroy(cr);
  cairo_surface_destroy(cs);

  auto* px = static_cast<uint32_t*>(data);
  for (int i = 0; i < a.width * a.height; ++i) px[i] |= 0xff000000u;

  wl_surface_attach(a.surface, buf, 0, 0);
  wl_surface_damage(a.surface, 0, 0, a.width, a.height);
  wl_surface_commit(a.surface);
  wl_buffer_destroy(buf);
  ::munmap(data, size);
}

static void XdgConfigure(void* data, xdg_surface* xdg, uint32_t serial) {
  auto* a = static_cast<App*>(data);
  xdg_surface_ack_configure(xdg, serial);
  a->configured = true;
  Paint(*a);
}
static const xdg_surface_listener kXdg = {XdgConfigure};

static void TopConfigure(void* data, xdg_toplevel*, int32_t w, int32_t h,
                         wl_array*) {
  auto* a = static_cast<App*>(data);
  if (w > 0) a->width = w;
  if (h > 0) a->height = h;
}
static void TopClose(void* data, xdg_toplevel*) {
  static_cast<App*>(data)->running = false;
}
static void TopBounds(void*, xdg_toplevel*, int32_t, int32_t) {}
static void TopCaps(void*, xdg_toplevel*, wl_array*) {}
static const xdg_toplevel_listener kTop = {TopConfigure, TopClose, TopBounds,
                                          TopCaps};

int main() {
  App a;
  a.display = wl_display_connect(nullptr);
  if (!a.display) {
    std::cerr << "hello_gui: cannot connect Wayland ("
              << (std::getenv("WAYLAND_DISPLAY")
                      ? std::getenv("WAYLAND_DISPLAY")
                      : "unset")
              << ")\n";
    return 1;
  }
  wl_registry* reg = wl_display_get_registry(a.display);
  wl_registry_add_listener(reg, &kReg, &a);
  wl_display_roundtrip(a.display);
  if (!a.compositor || !a.shm || !a.wm) {
    std::cerr << "hello_gui: missing globals\n";
    return 1;
  }
  xdg_wm_base_add_listener(a.wm, &kWm, &a);
  a.surface = wl_compositor_create_surface(a.compositor);
  a.xdg = xdg_wm_base_get_xdg_surface(a.wm, a.surface);
  xdg_surface_add_listener(a.xdg, &kXdg, &a);
  a.top = xdg_surface_get_toplevel(a.xdg);
  xdg_toplevel_add_listener(a.top, &kTop, &a);
  xdg_toplevel_set_title(a.top, "PLNA Hello GUI");
  xdg_toplevel_set_app_id(a.top, "com.plna.demo.hello_gui");
  wl_surface_commit(a.surface);

  std::cout << "hello_gui: connected to " << getenv("WAYLAND_DISPLAY") << "\n";
  while (a.running && wl_display_dispatch(a.display) != -1) {
  }
  return 0;
}
