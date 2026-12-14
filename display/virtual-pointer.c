/* Holds a virtual pointer device open on the isolated compositor's seat so the browser sees a mouse
 * (pointer: fine, hover: hover). Talks only to the Wayland socket in WAYLAND_DISPLAY (the private
 * compositor), never to the desktop. Moves the cursor once to the screen centre, then idles. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <wayland-client.h>
#include "wlr-virtual-pointer-unstable-v1-client-protocol.h"

static struct wl_seat *seat;
static struct zwlr_virtual_pointer_manager_v1 *mgr;

static void global(void *data, struct wl_registry *reg, uint32_t name, const char *iface, uint32_t ver) {
    if (!strcmp(iface, wl_seat_interface.name))
        seat = wl_registry_bind(reg, name, &wl_seat_interface, 1);
    else if (!strcmp(iface, zwlr_virtual_pointer_manager_v1_interface.name))
        mgr = wl_registry_bind(reg, name, &zwlr_virtual_pointer_manager_v1_interface, ver < 2 ? ver : 2);
}
static void global_remove(void *data, struct wl_registry *reg, uint32_t name) {}
static const struct wl_registry_listener rl = { global, global_remove };

int main(int argc, char **argv) {
    struct wl_display *d = wl_display_connect(NULL);
    if (!d) { fprintf(stderr, "virtual-pointer: cannot connect to the compositor\n"); return 1; }
    struct wl_registry *reg = wl_display_get_registry(d);
    wl_registry_add_listener(reg, &rl, NULL);
    wl_display_roundtrip(d);
    if (!mgr) { fprintf(stderr, "virtual-pointer: compositor lacks zwlr_virtual_pointer_manager_v1\n"); return 2; }
    struct zwlr_virtual_pointer_v1 *p = zwlr_virtual_pointer_manager_v1_create_virtual_pointer(mgr, seat);
    uint32_t w = argc > 1 ? (uint32_t)atoi(argv[1]) : 1440, h = argc > 2 ? (uint32_t)atoi(argv[2]) : 900;
    zwlr_virtual_pointer_v1_motion_absolute(p, 0, w / 2, h / 2, w, h);
    zwlr_virtual_pointer_v1_frame(p);
    wl_display_flush(d);
    puts("ready");
    fflush(stdout);
    while (wl_display_dispatch(d) != -1) {}
    return 0;
}
