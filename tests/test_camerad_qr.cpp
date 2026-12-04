#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "plna/crypto/base64.hpp"
#include "plna/ipc/capability.hpp"
#include "plna/ipc/frame.hpp"
#include "plna/ipc/protocol.hpp"
#include "plna/ipc/socket_util.hpp"

namespace fs = std::filesystem;

static pid_t g_pid = -1;

static void CleanupChild() {
  if (g_pid > 0) {
    ::kill(g_pid, SIGKILL);
    int st = 0;
    ::waitpid(g_pid, &st, 0);
    g_pid = -1;
  }
}

static void Require(bool ok, const std::string& msg) {
  if (!ok) {
    std::cerr << "FAIL: " << msg << "\n";
    CleanupChild();
    std::exit(1);
  }
}

static int Run(const std::vector<std::string>& argv) {
  std::vector<char*> raw;
  raw.reserve(argv.size() + 1);
  for (const auto& a : argv) raw.push_back(const_cast<char*>(a.c_str()));
  raw.push_back(nullptr);
  const pid_t pid = ::fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    ::execvp(raw[0], raw.data());
    _exit(127);
  }
  int st = 0;
  if (::waitpid(pid, &st, 0) < 0) return -1;
  if (!WIFEXITED(st)) return -1;
  return WEXITSTATUS(st);
}

static bool FileNonEmpty(const fs::path& p) {
  std::error_code ec;
  return fs::is_regular_file(p, ec) && !ec && fs::file_size(p, ec) > 32 && !ec;
}

// python3 qrcode, else ImageMagick convert + qrencode. 77 if neither works.
static int GenerateQr(const fs::path& dest) {
  const std::string path = dest.string();
  const int py = Run({"python3", "-c",
                      "import qrcode,sys\n"
                      "qrcode.make('plna-test-qr').save(sys.argv[1])\n",
                      path});
  if (py == 0 && FileNonEmpty(dest)) return 0;

  const fs::path pbm = dest.string() + ".pbm";
  const int qre = Run({"qrencode", "-t", "PBM", "-s", "6", "-m", "2", "-o",
                       pbm.string(), "plna-test-qr"});
  if (qre == 0 && FileNonEmpty(pbm)) {
    const int cv = Run({"convert", pbm.string(), dest.string()});
    fs::remove(pbm);
    if (cv == 0 && FileNonEmpty(dest)) return 0;
  }
  std::cerr << "SKIP: cannot generate QR (python3 qrcode / qrencode+convert)\n";
  return 77;
}

static std::string Err(const plna::ipc::Response& r) {
  return r.error.value_or("");
}

static plna::ipc::Response Call(const fs::path& sock, const std::string& method,
                                const nlohmann::json& body) {
  const int fd = plna::ipc::ConnectUnix(sock.string());
  Require(fd >= 0, "connect camerad");
  plna::ipc::BackendRequest req;
  req.id = "qr1";
  req.package = "com.plna.test.camerad";
  req.method = method;
  req.body = body;
  const std::string secret = plna::ipc::DefaultIpcSecret();
  req.gateway =
      plna::ipc::MintBackendGateway(req.id, req.package, req.method, secret);
  Require(plna::ipc::WriteFrame(fd, plna::ipc::SerializeBackendRequest(req)),
          "write");
  std::string raw;
  Require(plna::ipc::ReadFrame(fd, raw), "read");
  plna::ipc::CloseFd(fd);
  return plna::ipc::ParseResponse(raw);
}

static bool HasText(const nlohmann::json& body, const std::string& want) {
  if (!body.contains("texts") || !body["texts"].is_array()) return false;
  for (const auto& t : body["texts"]) {
    if (t.is_string() && t.get<std::string>() == want) return true;
  }
  return false;
}

static std::vector<uint8_t> ReadAll(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                              std::istreambuf_iterator<char>());
}

int main() {
  const char* bin_env = std::getenv("PLNA_CAMERAD_BIN");
  const fs::path bin =
      bin_env ? fs::path(bin_env) : fs::path("system/camerad/camerad");
  if (!fs::exists(bin)) {
    std::cerr << "SKIP: camerad missing\n";
    return 77;
  }

  auto need =
      plna::ipc::RequiredPermission("plna.service.camerad/v1", "decode_qr");
  Require(need && *need == "plna.permission.CAMERA_SCAN",
          "decode_qr maps to CAMERA_SCAN");
  auto still =
      plna::ipc::RequiredPermission("plna.service.camerad/v1", "capture_still");
  Require(still && *still == "plna.permission.CAMERA", "capture_still stays CAMERA");

  const fs::path tmp = fs::temp_directory_path() / "plna-camerad-qr-test";
  fs::remove_all(tmp);
  const fs::path root = tmp / "sys";
  fs::create_directories(root / "run" / "plna-ipc");
  fs::create_directories(root / "data" / "system" / "qr");
  fs::create_directories(tmp / "outside_dir");

  const fs::path qr = root / "data" / "system" / "oobe_qr.png";
  const int gen = GenerateQr(qr);
  if (gen == 77) {
    fs::remove_all(tmp);
    return 77;
  }
  Require(gen == 0, "generate qr");

  fs::copy_file(qr, root / "data" / "system" / "qr" / "scan.png");
  fs::copy_file(qr, tmp / "outside.png");
  fs::copy_file(qr, tmp / "outside_dir" / "qr.png");
  fs::create_symlink(tmp / "outside_dir", root / "sub");
  fs::create_symlink("/etc/passwd", root / "passwd_link");
  fs::create_symlink(qr, root / "data" / "system" / "qr" / "alias.png");
  {
    std::ofstream note(root / "data" / "system" / "qr" / "note.txt");
    note << "not a png\n";
  }
  auto JailDeny = [](const std::string& err) {
    return err.find("escape") != std::string::npos ||
           err.find("inbox") != std::string::npos;
  };

  const auto png = ReadAll(qr);
  Require(png.size() > 32, "qr bytes");
  const std::string b64 = plna::crypto::Base64Encode(png);

  const auto sock = root / "run" / "plna-ipc" / "camerad.sock";
  g_pid = ::fork();
  Require(g_pid >= 0, "fork");
  if (g_pid == 0) {
    std::string exe = bin.string();
    std::string rt = root.string();
    char* argv[] = {exe.data(), const_cast<char*>("serve"),
                    const_cast<char*>("--root"), rt.data(), nullptr};
    ::execv(argv[0], argv);
    _exit(127);
  }
  for (int i = 0; i < 100 && !fs::exists(sock); ++i) ::usleep(20000);
  Require(fs::exists(sock), "camerad sock");

  // Path jail — fail closed before trusting a decode.
  {
    auto r = Call(sock, "decode_qr", {{"png_path", "/etc/passwd"}});
    Require(!r.ok && JailDeny(Err(r)), "absolute escape: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", {{"png_path", "../outside.png"}});
    Require(!r.ok && JailDeny(Err(r)), "relative escape: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", {{"png_path", "sub/qr.png"}});
    Require(!r.ok && JailDeny(Err(r)), "symlink dir escape: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", {{"png_path", "passwd_link"}});
    Require(!r.ok && JailDeny(Err(r)), "symlink file escape: " + Err(r));
  }
  {
    const fs::path evil = tmp / "sys-evil" / "x.png";
    fs::create_directories(tmp / "sys-evil");
    std::ofstream o(evil);
    o << "x";
    auto r = Call(sock, "decode_qr", {{"png_path", evil.string()}});
    Require(!r.ok && JailDeny(Err(r)), "prefix sibling escape: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr",
                  {{"png_b64", b64}, {"png_path", "data/system/oobe_qr.png"}});
    Require(!r.ok && Err(r).find("ambiguous") != std::string::npos,
            "ambiguous input: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", nlohmann::json::object());
    Require(!r.ok && Err(r).find("DENIED") != std::string::npos, "empty body");
  }
  {
    auto r = Call(sock, "decode_qr",
                  {{"png_path", "data/system/qr/note.txt"}});
    Require(!r.ok && Err(r).find("DENIED") != std::string::npos,
            "inside non-png denied: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", {{"png_path", "qr.png"}});
    Require(!r.ok && JailDeny(Err(r)), "outside inbox: " + Err(r));
  }

  auto decoded = Call(sock, "decode_qr", {{"png_b64", b64}});
  if (!decoded.ok && Err(decoded).find("zbar unavailable") != std::string::npos) {
    std::cerr << "SKIP: zbar unavailable at compile time\n";
    CleanupChild();
    fs::remove_all(tmp);
    return 77;
  }
  Require(decoded.ok, "b64 decode: " + Err(decoded));
  Require(HasText(decoded.body, "plna-test-qr"), "b64 text");
  Require(decoded.body.value("count", -1) ==
              static_cast<int>(decoded.body["texts"].size()) &&
              decoded.body.value("count", 0) >= 1,
          "b64 count");

  {
    auto r = Call(sock, "decode_qr",
                  {{"png_path", "data/system/oobe_qr.png"}});
    Require(r.ok && HasText(r.body, "plna-test-qr"),
            "oobe drop: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr", {{"png_path", qr.string()}});
    Require(r.ok && HasText(r.body, "plna-test-qr"),
            "absolute oobe drop: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr",
                  {{"png_path", "data/system/qr/scan.png"}});
    Require(r.ok && HasText(r.body, "plna-test-qr"),
            "inbox scan: " + Err(r));
  }
  {
    auto r = Call(sock, "decode_qr",
                  {{"png_path", "data/system/qr/alias.png"}});
    Require(r.ok && HasText(r.body, "plna-test-qr"),
            "symlink inside inbox: " + Err(r));
  }
  {
    // 1x1 PNG — valid image, no symbol. Caller treats count 0 as fail-closed.
    const char* blank =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    auto r = Call(sock, "decode_qr", {{"png_b64", blank}});
    Require(r.ok, "blank png: " + Err(r));
    Require(r.body.value("count", -1) == 0, "blank count 0");
    Require(r.body.contains("texts") && r.body["texts"].empty(), "blank texts");
  }

  CleanupChild();
  fs::remove_all(tmp);
  std::cout << "test_camerad_qr OK\n";
  return 0;
}
