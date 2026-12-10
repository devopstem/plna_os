#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "plna/harden/ro_attest.hpp"
#include "plna/harden/selfcheck.hpp"

namespace fs = std::filesystem;

namespace {

struct BootConfig {
  fs::path root = "sysroot";
  bool host_mode = true;
  bool strict = false;  // fail-closed on selfcheck
  bool run_selfcheck = true;
};

// ADR-009 cells contract — consumed by selfcheck mount_policy.
bool WriteMountPolicy(const fs::path& root) {
  const fs::path path = root / "data" / "system" / "mount_policy.json";
  std::ofstream out(path, std::ios::trunc);
  if (!out)
    return false;
  out << "{\n"
      << "  \"version\": 1,\n"
      << "  \"adr\": \"ADR-009\",\n"
      << "  \"ro_slots\": [\"system\", \"plna\", \"vendor\"],\n"
      << "  \"rw_cells\": [\n"
      << "    {\"path\": \"data/apps\", \"flags\": [\"nodev\", \"nosuid\", \"noexec\"]},\n"
      << "    {\"path\": \"data/system\", \"flags\": [\"nodev\", \"nosuid\", \"noexec\"]},\n"
      << "    {\"path\": \"tmp\", \"flags\": [\"nodev\", \"nosuid\", \"noexec\"]}\n"
      << "  ],\n"
      << "  \"note\": \"scaffold policy; device images use dm-verity on RO slots\"\n"
      << "}\n";
  out.flush();
  return static_cast<bool>(out);
}

void EnsureHierarchy(const fs::path& root) {
  const std::vector<fs::path> dirs = {
      root / "system" / "bin",
      root / "system" / "lib",
      root / "system" / "etc",
      root / "plna" / "keys" / "publishers",
      root / "plna" / "themes",
      root / "plna" / "voice",
      root / "plna" / "voice" / "asr",
      root / "plna" / "voice" / "llm",
      root / "plna" / "voice" / "tts" / "voices",
      root / "plna" / "voice" / "wake",
      root / "plna" / "iot" / "boards",
      root / "apps",
      root / "data" / "apps",
      root / "data" / "system" / "packages",
      root / "data" / "db",
      root / "data" / "db" / "apps",
      root / "data" / "cache",
      root / "data" / "app-images",
      root / "security" / "mac",
      root / "security" / "caps",
      root / "security" / "attest",
      root / "run" / "plna-ipc",
      root / "run" / "plna-app-ipc",
      root / "tmp",
  };
  for (const auto& d : dirs) {
    fs::create_directories(d);
  }
}

bool WriteBootStamp(const fs::path& root, bool selfcheck_ok, bool host_mode, bool strict) {
  std::ofstream out(root / "run" / "plna-init.boot", std::ios::trunc);
  if (!out)
    return false;
  out << "plna-init " << (host_mode ? "host" : "device") << " boot\n";
  out << "selfcheck=" << (selfcheck_ok ? "pass" : "fail") << "\n";
  out << "mode=" << (host_mode ? "host" : "device") << "\n";
  out << "strict=" << (strict ? "1" : "0") << "\n";
  out.flush();
  return static_cast<bool>(out);
}

bool WriteDeviceModeMarker(const fs::path& marker) {
  std::ofstream out(marker, std::ios::trunc);
  if (!out)
    return false;
  out << "mode=device\n";
  out << "source=plna-init\n";
  out.flush();
  return static_cast<bool>(out);
}

void PrintBanner(const BootConfig& cfg) {
  std::cout << "╔══════════════════════════════════════╗\n"
            << "║         PLNA OS  ·  plna-init        ║\n"
            << "║      Security by devopstem           ║\n"
            << "╚══════════════════════════════════════╝\n"
            << "mode: " << (cfg.host_mode ? "host-scaffold" : "device") << "\n"
            << "strict: " << (cfg.strict ? "yes" : "no") << "\n"
            << "root: " << cfg.root << "\n";
}

}  // namespace

int main(int argc, char** argv) {
  BootConfig cfg;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc) {
      cfg.root = argv[++i];
    } else if (a == "--strict") {
      cfg.strict = true;
    } else if (a == "--no-selfcheck") {
      cfg.run_selfcheck = false;
    } else if (a == "--device") {
      cfg.host_mode = false;
      cfg.strict = true;
    } else if (a == "--help") {
      std::cout << "plna-init [--root <sysroot>] [--strict] [--device] "
                   "[--no-selfcheck]\n"
                << "  --strict  fail closed when selfcheck fails\n"
                << "  --device  strict + mode=device; writes "
                   "data/system/device_mode\n"
                << "  stamp run/plna-init.boot: selfcheck=pass|fail "
                   "mode=host|device strict=0|1\n";
      return 0;
    }
  }

  try {
    PrintBanner(cfg);
    std::cout << "[init] preparing filesystem hierarchy...\n";
    EnsureHierarchy(cfg.root);
    std::cout << "[init] hierarchy ready\n";

    if (!WriteMountPolicy(cfg.root)) {
      std::cerr << "[init] cannot write data/system/mount_policy.json\n";
      if (cfg.strict)
        return 1;
    } else {
      std::cout << "[init] mount_policy.json written (ADR-009)\n";
    }

    {
      std::string err;
      if (!plna::harden::WriteRoManifest(cfg.root.string(), err)) {
        std::cerr << "[init] ro_manifest: " << err << "\n";
        if (cfg.strict)
          return 1;
      } else {
        std::cout << "[init] security/attest/ro_manifest.sha512 written\n";
      }
    }

    if (!cfg.host_mode) {
      if (!WriteDeviceModeMarker(cfg.root / "data" / "system" / "device_mode")) {
        std::cerr << "[init] fail-closed: cannot write data/system/device_mode\n";
        return 1;
      }
      std::cout << "[init] device_mode marker set\n";
    } else {
      std::error_code ec;
      fs::remove(cfg.root / "data" / "system" / "device_mode", ec);
    }

    if (!cfg.run_selfcheck && cfg.strict) {
      std::cerr << "[init] --no-selfcheck refused in strict/device mode\n";
      if (!WriteBootStamp(cfg.root, false, cfg.host_mode, cfg.strict)) {
        std::cerr << "[init] could not write run/plna-init.boot\n";
      }
      return 1;
    }

    bool selfcheck_ok = true;
    if (cfg.run_selfcheck) {
      std::cout << "[init] hard-core selfcheck...\n";
      const auto report = plna::harden::RunSelfCheck(cfg.root.string(), cfg.strict);
      for (const auto& it : report.items) {
        std::cout << "  " << (it.ok ? "OK  " : "FAIL") << " " << it.id << " — " << it.detail
                  << "\n";
      }
      selfcheck_ok = report.ok;
      if (!selfcheck_ok) {
        std::cerr << "[init] SELFCHECK FAIL\n";
        if (cfg.strict) {
          if (!WriteBootStamp(cfg.root, false, cfg.host_mode, cfg.strict)) {
            std::cerr << "[init] could not write run/plna-init.boot\n";
          }
          std::cerr << "[init] fail-closed (strict/device): refusing to continue\n";
          std::cerr << "[init] selfcheck=fail blocks the next strict boot "
                       "until run/plna-init.boot is removed or rewritten\n";
          return 1;
        }
        std::cerr << "[init] continuing (non-strict scaffold)\n";
      } else {
        std::cout << "[init] SELFCHECK PASS\n";
      }
    }

    if (!WriteBootStamp(cfg.root, selfcheck_ok, cfg.host_mode, cfg.strict)) {
      std::cerr << "[init] could not write run/plna-init.boot\n";
      if (cfg.strict)
        return 1;
    }
    std::cout << "[init] sockets under " << (cfg.root / "run" / "plna-ipc") << "\n";
    std::cout << "[init] start next: ipcd, brokers, plna-shell\n";
    std::cout << "[init] " << (cfg.host_mode ? "host scaffold" : "device")
              << " complete (not PID 1)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "plna-init fatal: " << ex.what() << "\n";
    return 1;
  }
}
