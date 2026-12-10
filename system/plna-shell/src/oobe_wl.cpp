#include "oobe_wl.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "plna/harden/owner_pin.hpp"

namespace {
void ScrubString(std::string* s) {
  if (!s || s->empty())
    return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}
}  // namespace

namespace plna::shell {
namespace {

constexpr const char* kDefaultEnrollDrop = "data/system/oobe_enroll.json";

std::string DropPath(const std::string& root) {
  if (const char* e = std::getenv("PLNA_OOBE_ENROLL_PATH")) {
    if (*e)
      return e;
  }
  return root + "/" + kDefaultEnrollDrop;
}

}  // namespace

void OobeUiInit(OobeUi* ui, const std::string& root) {
  if (!ui)
    return;
  *ui = OobeUi{};
  auto ssids = ListTrustedSsids(root);
  if (!ssids.empty())
    ui->wifi_ssid = ssids[0];
  ui->enroll_path = DropPath(root);
  ui->status = "Language: tap EN or RU";
}

void OobeUiPaintHints(OobeUi* ui, const std::string& root) {
  if (!ui)
    return;
  switch (ui->step) {
    case OobeStep::Language:
      ui->status = "Language: tap EN / RU";
      break;
    case OobeStep::Network:
      ui->status = "Wi-Fi: tap a trusted SSID";
      break;
    case OobeStep::Enroll:
      ui->status =
          std::string("Enroll file: ") + ui->enroll_path + " — tap APPLY (drop QR payload there)";
      break;
    case OobeStep::Pin:
      ui->status =
          ui->focus_path ? "Owner PIN: tap digits, then OK" : "Confirm PIN: tap digits, then OK";
      break;
    case OobeStep::Done:
      ui->status = ui->failed ? "OOBE failed" : "Enrolled — relaunch shell";
      break;
  }
  (void)root;
}

static bool AdvanceFromLanguage(OobeUi* ui, const std::string& root, bool ru) {
  std::string err;
  ui->lang = ru ? "ru" : "en";
  if (!WriteLocale(root, ui->lang, &err)) {
    ui->status = err;
    return true;
  }
  ui->step = OobeStep::Network;
  auto ssids = ListTrustedSsids(root);
  ui->wifi_index = 0;
  if (!ssids.empty())
    ui->wifi_ssid = ssids[0];
  OobeUiPaintHints(ui, root);
  return true;
}

static bool AdvanceNetwork(OobeUi* ui, const std::string& root) {
  std::string err;
  if (!ConnectWifiViaNetd(root, ui->wifi_ssid, &err)) {
    ui->status = err;
    return true;
  }
  ui->step = OobeStep::Enroll;
  ui->enroll_path = DropPath(root);
  OobeUiPaintHints(ui, root);
  return true;
}

static bool ApplyEnrollStep(OobeUi* ui,
                            const std::string& root,
                            const std::string& enroll_bin,
                            const std::string& hub_pub,
                            const std::string& hub_store,
                            const std::string& packaged_bin) {
  std::string err;
  if (hub_pub.empty()) {
    ui->status = "DENIED: launch with --hub-pub <file>";
    return true;
  }
  if (!TryConsumeCameradQr(root, ui->enroll_path, &err)) {
    ui->status = err;
    return true;
  }
  if (!ApplyEnrollFromFile(
          root, enroll_bin, ui->enroll_path, hub_pub, hub_store, packaged_bin, &err)) {
    ui->status = err;
    return true;
  }
  ui->step = OobeStep::Pin;
  ui->pin.clear();
  ui->pin_confirm.clear();
  ui->focus_path = true;
  OobeUiPaintHints(ui, root);
  return true;
}

static bool FinishPin(OobeUi* ui, const std::string& root) {
  if (ui->focus_path) {
    if (ui->pin.size() < 6) {
      ui->status = "DENIED: PIN too short";
      return true;
    }
    ui->focus_path = false;
    ui->status = "Confirm PIN — tap digits, then OK";
    return true;
  }
  if (ui->pin != ui->pin_confirm) {
    ui->status = "DENIED: PIN mismatch";
    ui->pin.clear();
    ui->pin_confirm.clear();
    ui->focus_path = true;
    return true;
  }
  auto r = plna::harden::SetOwnerPin(root, ui->pin);
  ScrubString(&ui->pin);
  ScrubString(&ui->pin_confirm);
  if (!r.ok) {
    ui->status = r.error;
    ui->focus_path = true;
    return true;
  }
  ui->step = OobeStep::Done;
  ui->done = true;
  ui->status = "OOBE complete — relaunch shell";
  return true;
}

bool OobeUiClick(OobeUi* ui,
                 const std::string& root,
                 double x,
                 double y,
                 const std::string& enroll_bin,
                 const std::string& hub_pub,
                 const std::string& hub_store,
                 const std::string& packaged_bin,
                 const std::string& securityd_bin) {
  (void)securityd_bin;
  if (!ui || ui->done)
    return false;

  if (ui->step == OobeStep::Language) {
    if (y >= 230 && y <= 274) {
      if (x >= 72 && x <= 192)
        return AdvanceFromLanguage(ui, root, false);
      if (x >= 220 && x <= 340)
        return AdvanceFromLanguage(ui, root, true);
    }
  }
  if (ui->step == OobeStep::Network) {
    auto ssids = ListTrustedSsids(root);
    for (size_t i = 0; i < ssids.size(); ++i) {
      const double top = 230.0 + static_cast<double>(i) * 40.0;
      if (y >= top && y <= top + 36 && x >= 72 && x <= 432) {
        ui->wifi_index = static_cast<int>(i);
        ui->wifi_ssid = ssids[i];
        return AdvanceNetwork(ui, root);
      }
    }
  }
  if (ui->step == OobeStep::Enroll) {
    if (y >= 280 && y <= 324 && x >= 72 && x <= 272) {
      return ApplyEnrollStep(ui, root, enroll_bin, hub_pub, hub_store, packaged_bin);
    }
  }
  if (ui->step == OobeStep::Pin) {
    // Digit pad: 3x4 grid starting at (72, 230) — match Paint.
    std::string* field = ui->focus_path ? &ui->pin : &ui->pin_confirm;
    for (int row = 0; row < 4; ++row) {
      for (int col = 0; col < 3; ++col) {
        const double bx = 72 + col * 70;
        const double by = 230 + row * 50;
        if (x >= bx && x <= bx + 60 && y >= by && y <= by + 40) {
          const int idx = row * 3 + col;
          if (idx < 9) {
            if (field->size() < 32)
              *field += static_cast<char>('1' + idx);
            return true;
          }
          if (idx == 9) {  // clear
            field->clear();
            return true;
          }
          if (idx == 10) {  // 0
            if (field->size() < 32)
              *field += '0';
            return true;
          }
          if (idx == 11) {  // OK
            return FinishPin(ui, root);
          }
        }
      }
    }
  }
  return false;
}

bool OobeUiKey(OobeUi* ui,
               const std::string& root,
               uint32_t keysym,
               const std::string& utf8,
               const std::string& enroll_bin,
               const std::string& hub_pub,
               const std::string& hub_store,
               const std::string& packaged_bin,
               const std::string& securityd_bin) {
  // Linux keycodes when keysym channel unused: we pass keycode in keysym field
  // from shell (KEY_*). utf8 unused for pad-driven PIN.
  (void)utf8;
  (void)securityd_bin;
  if (!ui || ui->done)
    return false;
  // KEY_ENTER=28, KEY_1=2 ... KEY_0=11, KEY_UP=103, KEY_DOWN=108
  if (keysym == 28) {
    if (ui->step == OobeStep::Language)
      return AdvanceFromLanguage(ui, root, ui->lang == "ru");
    if (ui->step == OobeStep::Network)
      return AdvanceNetwork(ui, root);
    if (ui->step == OobeStep::Enroll)
      return ApplyEnrollStep(ui, root, enroll_bin, hub_pub, hub_store, packaged_bin);
    if (ui->step == OobeStep::Pin)
      return FinishPin(ui, root);
  }
  if (ui->step == OobeStep::Language) {
    if (keysym == 2)
      return AdvanceFromLanguage(ui, root, false);
    if (keysym == 3)
      return AdvanceFromLanguage(ui, root, true);
  }
  if (ui->step == OobeStep::Network) {
    auto ssids = ListTrustedSsids(root);
    if (ssids.empty())
      return false;
    if (keysym == 103) {
      ui->wifi_index =
          (ui->wifi_index - 1 + static_cast<int>(ssids.size())) % static_cast<int>(ssids.size());
      ui->wifi_ssid = ssids[static_cast<size_t>(ui->wifi_index)];
      return true;
    }
    if (keysym == 108) {
      ui->wifi_index = (ui->wifi_index + 1) % static_cast<int>(ssids.size());
      ui->wifi_ssid = ssids[static_cast<size_t>(ui->wifi_index)];
      return true;
    }
  }
  if (ui->step == OobeStep::Pin) {
    std::string* field = ui->focus_path ? &ui->pin : &ui->pin_confirm;
    // KEY_1..KEY_9 = 2..10, KEY_0 = 11, KEY_BACKSPACE = 14
    if (keysym >= 2 && keysym <= 10 && field->size() < 32) {
      *field += static_cast<char>('0' + (keysym - 1));
      return true;
    }
    if (keysym == 11 && field->size() < 32) {
      *field += '0';
      return true;
    }
    if (keysym == 14) {
      if (!field->empty())
        field->pop_back();
      return true;
    }
  }
  return false;
}

}  // namespace plna::shell
