#pragma once

#include <cstdint>
#include <string>

#include "oobe.hpp"

namespace plna::shell {

// Interactive Wayland OOBE state (driven by seat clicks/keys).
struct OobeUi {
  OobeStep step = OobeStep::Language;
  std::string lang = "en";
  std::string wifi_ssid = "PLNA-Store";
  std::string enroll_path;
  std::string pin;
  std::string pin_confirm;
  std::string status = "Select language";
  bool focus_path = true;  // enroll path vs pin field
  int wifi_index = 0;
  bool done = false;
  bool failed = false;

  // Hit-test helpers in shell coords (buttons).
  // Language: two buttons. Network: list. Enroll: path field + Apply.
  // PIN: field + Confirm.
};

void OobeUiInit(OobeUi* ui, const std::string& root);
void OobeUiPaintHints(OobeUi* ui, const std::string& root);

// Click at (x,y) in surface coords. Returns true if UI dirty.
bool OobeUiClick(OobeUi* ui,
                 const std::string& root,
                 double x,
                 double y,
                 const std::string& enroll_bin,
                 const std::string& hub_pub,
                 const std::string& hub_store,
                 const std::string& packaged_bin,
                 const std::string& securityd_bin);

// UTF-8 text / special keys. keysym: 0=text, 65293=Return, 65288=BackSpace.
bool OobeUiKey(OobeUi* ui,
               const std::string& root,
               uint32_t keysym,
               const std::string& utf8,
               const std::string& enroll_bin,
               const std::string& hub_pub,
               const std::string& hub_store,
               const std::string& packaged_bin,
               const std::string& securityd_bin);

}  // namespace plna::shell
