#pragma once

#include <optional>
#include <string>

#include <nlohmann/json.hpp>

namespace plna::ipc {

struct Request {
  int v = 1;
  std::string id;
  std::string token;
  std::string service;
  std::string method;
  std::string need_perm;
  nlohmann::json body = nlohmann::json::object();
};

struct Response {
  int v = 1;
  std::string id;
  bool ok = false;
  std::optional<std::string> error;
  nlohmann::json body = nlohmann::json::object();
};

struct BackendRequest {
  int v = 1;
  std::string id;
  std::string package;
  std::string method;
  std::string gateway;  // HMAC hop from ipcd; required by brokers
  nlohmann::json body = nlohmann::json::object();
};

Request ParseRequest(const std::string& raw);
std::string SerializeRequest(const Request& r);

Response ParseResponse(const std::string& raw);
std::string SerializeResponse(const Response& r);

BackendRequest ParseBackendRequest(const std::string& raw);
std::string SerializeBackendRequest(const BackendRequest& r);

}  // namespace plna::ipc
