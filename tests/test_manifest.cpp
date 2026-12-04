#include <cassert>
#include <iostream>
#include <optional>
#include <string>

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
  assert(!m.abi.has_value());
  assert(plna::manifest::Validate(m).empty());
  auto canon = plna::manifest::SerializeCanonical(m);
  assert(!canon.empty());
  assert(canon.find("\"abi\"") == std::string::npos);

  const std::optional<std::string> x86{"x86_64"};
  const std::optional<std::string> arm{"aarch64"};
  const std::optional<std::string> any{"any"};
  assert(plna::manifest::AbiAllowsInstall(std::nullopt, x86));
  assert(plna::manifest::AbiAllowsInstall(any, arm));
  assert(plna::manifest::AbiAllowsInstall(x86, x86));
  assert(plna::manifest::AbiAllowsInstall(arm, arm));
  assert(!plna::manifest::AbiAllowsInstall(arm, x86));
  assert(!plna::manifest::AbiAllowsInstall(x86, arm));
  assert(!plna::manifest::AbiAllowsInstall(x86, std::nullopt));
  assert(!plna::manifest::AbiAllowsInstall(std::optional<std::string>{""}, x86));
  assert(!plna::manifest::AbiAllowsInstall(std::optional<std::string>{"mips"}, x86));

  const auto host = plna::manifest::HostAbi();
  assert(host.has_value());
  assert(*host == "x86_64" || *host == "aarch64");
  const std::optional<std::string> foreign =
      (*host == "x86_64") ? arm : x86;
  assert(plna::manifest::AbiAllowsInstall(host, host));
  assert(plna::manifest::AbiAllowsInstall(any, host));
  assert(!plna::manifest::AbiAllowsInstall(foreign, host));

  m.abi = *host;
  auto pinned = plna::manifest::SerializeCanonical(m);
  auto round = plna::manifest::Parse(pinned);
  assert(round.abi && *round.abi == *host);
  assert(plna::manifest::Validate(round).empty());

  m.abi = std::string{"ppc64"};
  assert(!plna::manifest::Validate(m).empty());

  std::cout << "test_manifest OK\n";
  return 0;
}
