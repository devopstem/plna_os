#include <cairo/cairo.h>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/harden/owner_pin.hpp"

#include "hub_claim.hpp"
#include "oobe.hpp"
#include "tty_hud.hpp"
#include "wayland_shell.hpp"

namespace fs = std::filesystem;

namespace {

int DumpPng(const std::string& path) {
  cairo_surface_t* s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 960, 640);
  cairo_t* cr = cairo_create(s);
  cairo_set_source_rgb(cr, 0.027, 0.039, 0.059);
  cairo_paint(cr);
  cairo_set_source_rgb(cr, 0.22, 1.0, 0.08);
  cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
  cairo_set_font_size(cr, 48);
  cairo_move_to(cr, 48, 78);
  cairo_show_text(cr, "PLNA");
  cairo_set_source_rgb(cr, 0.92, 0.95, 0.98);
  cairo_set_font_size(cr, 30);
  cairo_move_to(cr, 185, 78);
  cairo_show_text(cr, "OS");
  const cairo_status_t st = cairo_surface_write_to_png(s, path.c_str());
  cairo_destroy(cr);
  cairo_surface_destroy(s);
  if (st != CAIRO_STATUS_SUCCESS)
    return 1;
  std::cout << "wrote " << path << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  plna::shell::ShellOptions opt;
  std::string mode = "auto";
  std::string dump_png;
  bool nested = true;
  bool force_oobe = false;
  bool oobe_apply = false;
  std::string enroll_profile;
  std::string hub_pub;
  std::string hub_store;
  std::string enroll_bin = "plna-enroll";
  std::string packaged_bin;
  std::string seed_packages_dir;
  std::string securityd_bin = "securityd";
  std::string owner_pin;
  bool seed_hub_home = false;  // demo/debug only — claim blank site.hub then UI

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc)
      opt.root = argv[++i];
    else if (a == "--theme" && i + 1 < argc)
      opt.theme = argv[++i];
    else if (a == "--wayland")
      mode = "wayland";
    else if (a == "--tty")
      mode = "tty";
    else if (a == "--no-nested")
      nested = false;
    else if (a == "--kiosk")
      opt.kiosk = true;
    else if (a == "--oobe")
      force_oobe = true;
    else if (a == "--seed-hub-home")
      seed_hub_home = true;
    else if (a == "--oobe-apply")
      oobe_apply = true;
    else if (a == "--enroll-profile" && i + 1 < argc)
      enroll_profile = argv[++i];
    else if (a == "--hub-pub" && i + 1 < argc)
      hub_pub = argv[++i];
    else if (a == "--hub-store" && i + 1 < argc)
      hub_store = argv[++i];
    else if (a == "--enroll-bin" && i + 1 < argc)
      enroll_bin = argv[++i];
    else if (a == "--packaged" && i + 1 < argc)
      packaged_bin = argv[++i];
    else if (a == "--seed-packages" && i + 1 < argc)
      seed_packages_dir = argv[++i];
    else if (a == "--securityd-bin" && i + 1 < argc)
      securityd_bin = argv[++i];
    else if (a == "--owner-pin" && i + 1 < argc)
      owner_pin = argv[++i];
    else if (a == "--socket" && i + 1 < argc)
      opt.nested_socket = argv[++i];
    else if (a == "--launch" && i + 1 < argc)
      opt.launch.push_back(argv[++i]);
    else if (a == "--dump-png" && i + 1 < argc)
      dump_png = argv[++i];
    else if (a == "--help") {
      std::cerr << "plna-shell — PLNA system UI + nested compositor\n"
                << "  plna-shell --wayland --root <sysroot> [--kiosk] [--launch <app>]...\n"
                << "  plna-shell --tty --root <sysroot> [--oobe] [--hub-pub <pub>]\n"
                << "  plna-shell --oobe-apply --root <sysroot> --enroll-profile <json> "
                   "--hub-pub <pub> [--hub-store <dir>]\n"
                << "  plna-shell --dump-png <file.png>\n"
                << "  plna-shell --wayland --seed-hub-home --root <sysroot>"
                   " [--packaged <bin>] [--seed-packages <dir>]  (demo home)\n"
                << "Blank device (no enroll.json) → OOBE: lang → wifi stub → enroll.\n";
      return 0;
    }
  }
  opt.nested = nested;
  opt.hub_pub = hub_pub;
  opt.hub_store = hub_store;
  opt.enroll_bin = enroll_bin;
  opt.packaged_bin = packaged_bin;
  opt.seed_packages_dir = seed_packages_dir;
  opt.securityd_bin = securityd_bin;

  if (const char* e = std::getenv("PLNA_ENROLL_BIN")) {
    enroll_bin = e;
    opt.enroll_bin = e;
  }
  if (const char* e = std::getenv("PLNA_PACKAGED_BIN")) {
    packaged_bin = e;
    opt.packaged_bin = e;
  }
  if (const char* e = std::getenv("PLNA_SECURITYD_BIN")) {
    securityd_bin = e;
    opt.securityd_bin = e;
  }

  try {
    if (!dump_png.empty())
      return DumpPng(dump_png);

    if (seed_hub_home) {
      // Demo/debug only — never default-on in production images.
      const char* demo = std::getenv("PLNA_DEMO");
      if (!demo || demo[0] != '1' || demo[1] != '\0') {
        std::cerr << "DENIED: --seed-hub-home requires PLNA_DEMO=1\n";
        return 2;
      }
      // Ensure site.hub board + claim so Hub home is visible.
      fs::create_directories(fs::path(opt.root) / "etc" / "plna");
      fs::create_directories(fs::path(opt.root) / "data" / "system");
      {
        std::ofstream o(fs::path(opt.root) / "etc" / "plna" / "board.json");
        o << R"({"board":"generic-pc-hub","profile":"site.hub"})" << "\n";
      }
      if (plna::shell::NeedsHubClaim(opt.root)) {
        plna::shell::HubClaimInput in;
        in.lang = "en";
        in.hub_name = "PLNA Hub";
        in.owner_pin = "PlnaHub1!";
        in.wifi_ssid.clear();
        in.packaged_bin = opt.packaged_bin;
        in.seed_packages_dir = opt.seed_packages_dir;
        // Demo without --seed-packages may claim empty; factory must ship seed.
        if (in.seed_packages_dir.empty()) {
          ::setenv("PLNA_ALLOW_EMPTY_HUB_SEED", "1", 1);
        }
        std::string err;
        if (!plna::shell::CompleteHubClaim(opt.root, in, &err)) {
          explicit_bzero(in.owner_pin.data(), in.owner_pin.size());
          ::unsetenv("PLNA_ALLOW_EMPTY_HUB_SEED");
          std::cerr << err << "\n";
          return 1;
        }
        explicit_bzero(in.owner_pin.data(), in.owner_pin.size());
        // Do not leave empty-seed bypass sticky for later reclaim in this process.
        ::unsetenv("PLNA_ALLOW_EMPTY_HUB_SEED");
        std::cout << "seed-hub-home: claimed (demo password; PLNA_DEMO=1)\n";
      }
    }

    if (oobe_apply) {
      if (enroll_profile.empty() || hub_pub.empty() || owner_pin.empty()) {
        std::cerr << "DENIED: --oobe-apply needs --enroll-profile, --hub-pub, "
                     "--owner-pin\n";
        return 2;
      }
      std::string err;
      if (!plna::shell::WriteLocale(opt.root, "en", &err)) {
        std::cerr << err << "\n";
        return 1;
      }
      if (!plna::shell::ConnectWifiViaNetd(opt.root, "PLNA-Store", &err)) {
        std::cerr << err << "\n";
        return 1;
      }
      if (!plna::shell::ApplyEnrollFromFile(
              opt.root, enroll_bin, enroll_profile, hub_pub, hub_store, packaged_bin, &err)) {
        std::cerr << err << "\n";
        return 1;
      }
      {
        auto r = plna::harden::SetOwnerPin(opt.root, owner_pin);
        explicit_bzero(owner_pin.data(), owner_pin.size());
        owner_pin.clear();
        if (!r.ok) {
          std::cerr << "DENIED: set-owner-pin failed: " << r.error << "\n";
          return 1;
        }
      }
      (void)securityd_bin;
      std::cout << "oobe-apply ok\n";
      return 0;
    }

    // Hub PC claim is Wayland-first; TTY force_oobe stays terminal enroll path.
    const bool blank = force_oobe || plna::shell::NeedsTerminalOobe(opt.root);
    if (mode == "tty" || (!(mode == "wayland" || std::getenv("WAYLAND_DISPLAY")))) {
      if (plna::shell::NeedsHubClaim(opt.root)) {
        std::cerr << "plna-shell: hub PC claim requires Wayland (site.hub)\n";
        return 2;
      }
      if (blank) {
        return plna::shell::RunOobeTty(
            opt.root, enroll_bin, hub_pub, hub_store, packaged_bin, securityd_bin);
      }
      return plna::shell::RunTtyHud(opt.root, opt.theme);
    }
    if (mode == "wayland" || std::getenv("WAYLAND_DISPLAY")) {
      return plna::shell::RunWaylandShell(opt);
    }
    return plna::shell::RunTtyHud(opt.root, opt.theme);
  } catch (const std::exception& ex) {
    std::cerr << "plna-shell: " << ex.what() << "\n";
    return 1;
  }
}
