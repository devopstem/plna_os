#include <iostream>
#include <string>
#include <vector>

#include "plna/ipc/client.hpp"

void Usage() {
  std::cerr << "plna-call — call a PLNA service via ipcd\n"
            << "  plna-call --root <sysroot> --token <tok> --service <svc> "
               "--method <m> --need-perm <p> [--body <json>]\n";
}

int main(int argc, char** argv) {
  std::string root = "sysroot";
  std::string token;
  std::string service;
  std::string method;
  std::string need_perm;
  std::string body = "{}";

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc)
      root = argv[++i];
    else if (a == "--token" && i + 1 < argc)
      token = argv[++i];
    else if (a == "--service" && i + 1 < argc)
      service = argv[++i];
    else if (a == "--method" && i + 1 < argc)
      method = argv[++i];
    else if (a == "--need-perm" && i + 1 < argc)
      need_perm = argv[++i];
    else if (a == "--body" && i + 1 < argc)
      body = argv[++i];
    else if (a == "--help") {
      Usage();
      return 0;
    }
  }

  if (token.empty() || service.empty() || method.empty() || need_perm.empty()) {
    Usage();
    return 2;
  }

  try {
    plna::ipc::Request req{
        .id = "plna-call",
        .token = token,
        .service = service,
        .method = method,
        .need_perm = need_perm,
        .body = nlohmann::json::parse(body),
    };
    plna::ipc::Client client(plna::ipc::DefaultIpcdSocket(root));
    auto resp = client.Call(req);
    if (!resp.ok) {
      std::cerr << "FAILED: " << resp.error.value_or("unknown") << "\n";
      return 1;
    }
    std::cout << resp.body.dump(2) << "\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "plna-call: " << ex.what() << "\n";
    return 1;
  }
}
