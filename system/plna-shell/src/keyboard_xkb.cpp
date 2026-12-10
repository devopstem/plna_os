#include "keyboard_xkb.hpp"

#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <xkbcommon/xkbcommon.h>

namespace plna::shell {
namespace {

void ClearKeymap(XkbInput* in) {
  if (!in)
    return;
  if (in->state) {
    xkb_state_unref(in->state);
    in->state = nullptr;
  }
  if (in->keymap) {
    xkb_keymap_unref(in->keymap);
    in->keymap = nullptr;
  }
}

bool AdoptKeymap(XkbInput* in, xkb_keymap* keymap) {
  if (!in || !keymap)
    return false;
  xkb_state* state = xkb_state_new(keymap);
  if (!state) {
    xkb_keymap_unref(keymap);
    return false;
  }
  ClearKeymap(in);
  in->keymap = keymap;
  in->state = state;
  return true;
}

}  // namespace

void XkbInputInit(XkbInput* in) {
  if (!in)
    return;
  XkbInputDestroy(in);
  in->ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
}

void XkbInputDestroy(XkbInput* in) {
  if (!in)
    return;
  ClearKeymap(in);
  if (in->ctx) {
    xkb_context_unref(in->ctx);
    in->ctx = nullptr;
  }
}

bool XkbInputReady(const XkbInput& in) {
  return in.state != nullptr;
}

bool XkbInputLoadKeymapFd(XkbInput* in, int fd, uint32_t size) {
  if (fd < 0)
    return false;
  if (!in || !in->ctx || size < 2 || size > 1024 * 1024) {
    ::close(fd);
    return false;
  }
  void* map = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
  ::close(fd);
  if (map == MAP_FAILED)
    return false;

  xkb_keymap* keymap = xkb_keymap_new_from_string(in->ctx,
                                                  static_cast<const char*>(map),
                                                  XKB_KEYMAP_FORMAT_TEXT_V1,
                                                  XKB_KEYMAP_COMPILE_NO_FLAGS);
  ::munmap(map, size);
  if (!keymap)
    return false;
  return AdoptKeymap(in, keymap);
}

bool XkbInputLoadFallbackUsRu(XkbInput* in) {
  if (!in || !in->ctx)
    return false;
  const xkb_rule_names names = {
      .rules = nullptr,
      .model = "pc105",
      .layout = "us,ru",
      .variant = ",",
      .options = "grp:alt_shift_toggle",
  };
  xkb_keymap* keymap = xkb_keymap_new_from_names(in->ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
  if (!keymap)
    return false;
  return AdoptKeymap(in, keymap);
}

void XkbInputModifiers(
    XkbInput* in, uint32_t depressed, uint32_t latched, uint32_t locked, uint32_t group) {
  if (!in || !in->state)
    return;
  xkb_state_update_mask(in->state, depressed, latched, locked, 0, 0, group);
}

bool XkbInputKey(XkbInput* in, uint32_t wayland_key, bool pressed, XkbKeyResult* out) {
  if (!in || !in->state || !out)
    return false;
  *out = XkbKeyResult{};
  const xkb_keycode_t keycode = static_cast<xkb_keycode_t>(wayland_key + 8);
  const xkb_key_direction dir = pressed ? XKB_KEY_DOWN : XKB_KEY_UP;
  xkb_state_update_key(in->state, keycode, dir);
  out->shift =
      xkb_state_mod_name_is_active(in->state, XKB_MOD_NAME_SHIFT, XKB_STATE_MODS_EFFECTIVE) == 1;
  out->caps =
      xkb_state_mod_name_is_active(in->state, XKB_MOD_NAME_CAPS, XKB_STATE_MODS_EFFECTIVE) == 1;
  out->ctrl =
      xkb_state_mod_name_is_active(in->state, XKB_MOD_NAME_CTRL, XKB_STATE_MODS_EFFECTIVE) == 1;
  if (!pressed)
    return true;

  out->keysym = xkb_state_key_get_one_sym(in->state, keycode);
  char buf[64];
  const int n = xkb_state_key_get_utf8(in->state, keycode, buf, sizeof(buf));
  if (n > 0) {
    // Drop control characters (except none expected from get_utf8 for text).
    out->utf8.assign(buf, static_cast<size_t>(n));
    while (!out->utf8.empty()) {
      const unsigned char c = static_cast<unsigned char>(out->utf8.back());
      if (c >= 32)
        break;
      out->utf8.pop_back();
    }
  }
  return true;
}

}  // namespace plna::shell
