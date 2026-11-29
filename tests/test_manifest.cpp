#include <cassert>
#include <iostream>

#include "plna/manifest/manifest.hpp"

int main() {
  const char* raw = R"({
    "plna_format": 1,
    "package": "com.plna.demo.hello",
    "version": "0.1.0",
    "version_code": 1,
    "sdk_min": 1,
    "sdk_target": 1,
    "runtime": "native",
    "entry": "/app/bin/hello",
    "entry_native": "/app/bin/hello",
    "content_hash": "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "publisher": "plna-store",
    "permissions": ["plna.permission.NOTIFY"],
    "filesystem_rules": [
      {"path": "/data/apps/com.plna.demo.hello", "access": "rw"}
    ],
    "seccomp_profile": "PLNA_STRICT",
    "mac_type": "app_untrusted_t",
    "ipc_exports": [],
    "ipc_imports": ["plna.service.notifd/v1"],
    "ui": {"theme": "glass_neon", "surfaces": ["main"], "wayland_role": "application"},
    "resources": {"memory_max_mb": 128, "cpu_weight": 100, "gpu": "shared"}
  })";

  auto m = plna::manifest::Parse(raw);
  assert(m.package == "com.plna.demo.hello");
  assert(plna::manifest::Validate(m).empty());
  auto canon = plna::manifest::SerializeCanonical(m);
  assert(!canon.empty());
  std::cout << "test_manifest OK\n";
  return 0;
}
