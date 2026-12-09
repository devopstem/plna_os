// Gilfoyle-strict: sandbox disable flags fail closed; field images refuse demo.
#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "test_tmpdir.hpp"

namespace fs = std::filesystem;

static std::string SpawnBin() {
  if (const char* e = std::getenv("PLNA_SPAWN_BIN")) return e;
  return "system/plna-spawn/plna-spawn";
}

static int RunSpawn(const std::vector<std::string>& args,
                    const std::vector<std::pair<std::string, std::string>>& env) {
  const pid_t pid = ::fork();
  assert(pid >= 0);
  if (pid == 0) {
    for (const auto& kv : env) {
      if (kv.second.empty())
        ::unsetenv(kv.first.c_str());
      else
        ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
    }
    // Clear demo unless explicitly set in env list.
    bool set_demo = false;
    for (const auto& kv : env) {
      if (kv.first == "PLNA_DEMO") set_demo = true;
    }
    if (!set_demo) ::unsetenv("PLNA_DEMO");
    ::unsetenv("PLNA_ALLOW_SPAWN_OVERRIDE");
    ::unsetenv("PLNA_REQUIRE_BOOT_OK");

    std::vector<std::string> owned = args;
    std::vector<char*> av;
    av.reserve(owned.size() + 1);
    for (auto& s : owned) av.push_back(s.data());
    av.push_back(nullptr);
    ::execv(av[0], av.data());
    _exit(127);
  }
  int st = 0;
  ::waitpid(pid, &st, 0);
  if (!WIFEXITED(st)) return 127;
  return WEXITSTATUS(st);
}

int main() {
  const std::string bin = SpawnBin();
  if (::access(bin.c_str(), X_OK) != 0) {
    std::cerr << "SKIP: plna-spawn missing: " << bin << "\n";
    return 77;
  }

  plna::test::PrivateTmpDir tmp("spawn-flags");
  const fs::path root = tmp.path / "sys";
  fs::create_directories(root / "data" / "system");

  const std::vector<std::string> base = {bin, "--root", root.string(),
                                         "--package", "com.plna.t"};

  // Without PLNA_DEMO: every --no-* is DENIED (exit 2).
  for (const char* flag :
       {"--no-landlock", "--no-seccomp", "--no-namespaces", "--no-pid-ns",
        "--no-net-ns"}) {
    auto args = base;
    args.push_back(flag);
    const int rc = RunSpawn(args, {});
    assert(rc == 2 && "sandbox disable must DENY without PLNA_DEMO");
  }

  // Field image (device_mode): --no-* DENIED even with PLNA_DEMO=1.
  {
    std::ofstream(root / "data" / "system" / "device_mode") << "device\n";
    // Selfcheck stamp so RequireBootOk does not fail for other reasons first.
    // Field check on --no-* runs before boot selfcheck content validation…
    // Actually RequireBootOk runs after flag parse; --no-landlock returns 2
    // at AllowSandboxDisable(field=true) before boot gate.
    auto args = base;
    args.push_back("--no-landlock");
    const int rc =
        RunSpawn(args, {{"PLNA_DEMO", "1"}, {"PLNA_ALLOW_SPAWN_OVERRIDE", "1"}});
    assert(rc == 2 && "field image must DENY --no-landlock even with PLNA_DEMO");
    args = base;
    args.push_back("--no-seccomp");
    const int rc2 = RunSpawn(args, {{"PLNA_DEMO", "1"}});
    assert(rc2 == 2 && "field image must DENY --no-seccomp");
  }

  // Scaffold (no device_mode): PLNA_DEMO=1 allows flag parse (may fail later
  // on missing package root — not exit 2 from demo gate).
  {
    fs::remove(root / "data" / "system" / "device_mode");
    auto args = base;
    args.push_back("--no-seccomp");
    const int rc = RunSpawn(args, {{"PLNA_DEMO", "1"}});
    assert(rc != 2 && "scaffold PLNA_DEMO=1 must pass --no-seccomp gate");
  }

  std::cout << "test_spawn_flags OK\n";
  return 0;
}
