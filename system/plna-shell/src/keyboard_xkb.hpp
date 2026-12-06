#pragma once

#include <cstdint>
#include <string>

struct xkb_context;
struct xkb_keymap;
struct xkb_state;

namespace plna::shell {

// Wayland seat keyboard via libxkbcommon (compositor keymap + us,ru fallback).
struct XkbInput {
  xkb_context* ctx = nullptr;
  xkb_keymap* keymap = nullptr;
  xkb_state* state = nullptr;
};

struct XkbKeyResult {
  uint32_t keysym = 0;
  std::string utf8;
  bool shift = false;
  bool caps = false;
  bool ctrl = false;
};

void XkbInputInit(XkbInput* in);
void XkbInputDestroy(XkbInput* in);

// WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 fd — takes ownership of fd (always closed).
bool XkbInputLoadKeymapFd(XkbInput* in, int fd, uint32_t size);

// Offline appliance fallback: us,ru with Alt+Shift group toggle.
bool XkbInputLoadFallbackUsRu(XkbInput* in);

void XkbInputModifiers(XkbInput* in, uint32_t depressed, uint32_t latched,
                       uint32_t locked, uint32_t group);

// wayland_key = wl_keyboard key (linux evdev − 8).
bool XkbInputKey(XkbInput* in, uint32_t wayland_key, bool pressed,
                 XkbKeyResult* out);

bool XkbInputReady(const XkbInput& in);

}
