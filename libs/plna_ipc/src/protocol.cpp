#include "plna/ipc/protocol.hpp"

namespace plna::ipc {

Request ParseRequest(const std::string& raw) {
  const auto j = nlohmann::json::parse(raw);
  Request r;
  r.v = j.value("v", 1);
  r.id = j.value("id", "");
  r.token = j.value("token", "");
  r.service = j.at("service").get<std::string>();
  r.method = j.at("method").get<std::string>();
  r.need_perm = j.value("need_perm", "");
  r.body = j.value("body", nlohmann::json::object());
  return r;
}

std::string SerializeRequest(const Request& r) {
  nlohmann::json j{
      {"v", r.v},
      {"id", r.id},
      {"token", r.token},
      {"service", r.service},
      {"method", r.method},
      {"need_perm", r.need_perm},
      {"body", r.body},
  };
  return j.dump();
}

Response ParseResponse(const std::string& raw) {
  const auto j = nlohmann::json::parse(raw);
  Response r;
  r.v = j.value("v", 1);
  r.id = j.value("id", "");
  r.ok = j.value("ok", false);
  if (j.contains("error") && !j["error"].is_null()) {
    r.error = j["error"].get<std::string>();
  }
  r.body = j.value("body", nlohmann::json::object());
  return r;
}

std::string SerializeResponse(const Response& r) {
  nlohmann::json j{
      {"v", r.v},
      {"id", r.id},
      {"ok", r.ok},
      {"error", r.error.has_value() ? nlohmann::json(*r.error)
                                    : nlohmann::json(nullptr)},
      {"body", r.body},
  };
  return j.dump();
}

BackendRequest ParseBackendRequest(const std::string& raw) {
  const auto j = nlohmann::json::parse(raw);
  BackendRequest r;
  r.v = j.value("v", 1);
  r.id = j.value("id", "");
  r.package = j.at("package").get<std::string>();
  r.method = j.at("method").get<std::string>();
  r.gateway = j.value("gateway", "");
  r.body = j.value("body", nlohmann::json::object());
  return r;
}

std::string SerializeBackendRequest(const BackendRequest& r) {
  nlohmann::json j{
      {"v", r.v},
      {"id", r.id},
      {"package", r.package},
      {"method", r.method},
      {"gateway", r.gateway},
      {"body", r.body},
  };
  return j.dump();
}

}
