#include <cairo/cairo.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "tty_hud.hpp"
#include "wayland_shell.hpp"

namespace {

int DumpPng(const std::string& path) {
  cairo_surface_t* s =
      cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 960, 640);
  cairo_t* cr = cairo_create(s);
  cairo_set_source_rgb(cr, 0.027, 0.039, 0.059);
  cairo_paint(cr);
  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL,
                         CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 48);
  cairo_move_to(cr, 48, 78);
  cairo_show_text(cr, "PLNA");
  cairo_set_source_rgb(cr, 0.92, 0.95, 0.98);
  cairo_set_font_size(cr, 30);
  cairo_move_to(cr, 185, 78);
  cairo_show_text(cr, "SHELL");
  cairo_set_source_rgb(cr, 0.75, 0.9, 0.75);
  cairo_set_font_size(cr, 16);
  cairo_move_to(cr, 48, 120);
  cairo_show_text(cr, "Security by devopstem");
  const cairo_status_t st = cairo_surface_write_to_png(s, path.c_str());
  cairo_destroy(cr);
  cairo_surface_destroy(s);
  if (st != CAIRO_STATUS_SUCCESS) return 1;
  std::cout << "wrote " << path << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  plna::shell::ShellOptions opt;
  std::string mode = "auto";
  std::string dump_png;
  bool nested = true;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc) opt.root = argv[++i];
    else if (a == "--theme" && i + 1 < argc) opt.theme = argv[++i];
    else if (a == "--wayland") mode = "wayland";
    else if (a == "--tty") mode = "tty";
    else if (a == "--no-nested") nested = false;
    else if (a == "--kiosk") opt.kiosk = true;
    else if (a == "--socket" && i + 1 < argc) opt.nested_socket = argv[++i];
    else if (a == "--launch" && i + 1 < argc) opt.launch.push_back(argv[++i]);
    else if (a == "--dump-png" && i + 1 < argc) dump_png = argv[++i];
    else if (a == "--help") {
      std::cerr
          << "plna-shell — PLNA system UI + nested compositor\n"
          << "  plna-shell --wayland --root <sysroot> [--kiosk] [--launch <app>]...\n"
          << "  plna-shell --tty --root <sysroot>\n"
          << "  plna-shell --dump-png <file.png>\n";
      return 0;
    }
  }
  opt.nested = nested;

  try {
    if (!dump_png.empty()) return DumpPng(dump_png);
    if (mode == "tty") return plna::shell::RunTtyHud(opt.root, opt.theme);
    if (mode == "wayland" || std::getenv("WAYLAND_DISPLAY")) {
      return plna::shell::RunWaylandShell(opt);
    }
    return plna::shell::RunTtyHud(opt.root, opt.theme);
  } catch (const std::exception& ex) {
    std::cerr << "plna-shell: " << ex.what() << "\n";
    return 1;
  }
}
