#include <cstdlib>
#include <iostream>
#include <string>

#include "plna/sdk/client.hpp"

// Sample .plna-style native app: talks ONLY through libplna-sdk.
int main(int argc, char** argv) {
  std::string root = "sysroot";
  std::string token;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--root" && i + 1 < argc) root = argv[++i];
    else if (a == "--token" && i + 1 < argc) token = argv[++i];
  }
  if (token.empty()) {
    const char* env = std::getenv("PLNA_CAP_TOKEN");
    if (env) token = env;
  }
  if (token.empty()) {
    std::cerr << "hello_sdk — needs --token or PLNA_CAP_TOKEN\n";
    return 2;
  }

  plna::sdk::Client app(root, token);
  std::cout << "hello_sdk plna-sdk " << plna::sdk::Client::Version() << "\n";

  auto n = app.Notify("PLNA SDK", "Hello from libplna-sdk");
  if (!n.ok) {
    std::cerr << "notify failed: " << n.error << "\n";
    return 1;
  }
  std::cout << "notify ok\n";

  auto v = app.VoicePushIntent("hello daemon", "plna.intent.sdk.hello",
                               {{"from", "hello_sdk"}});
  if (!v.ok) {
    std::cerr << "voice failed: " << v.error << "\n";
    return 1;
  }
  std::cout << "voice intent ok: " << v.body.dump() << "\n";

  auto w = app.WifiStatus();
  if (w.ok) std::cout << "wifi: " << w.body.dump() << "\n";

  std::cout << "hello_sdk OK\n";
  return 0;
}
