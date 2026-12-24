// SPDX-License-Identifier: GPL-3.0-or-later
// Aqua LaunchAgent for the Mac key bar. Only explicit clipboard requests carry
// text here. The Android IME's commits stay on the panel's normal HID path.
#include <ApplicationServices/ApplicationServices.h>
#include <Carbon/Carbon.h>
#include <CoreFoundation/CoreFoundation.h>
#include "mac-display-fit.h"
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static bool display_only;
static CFFileDescriptorRef client;
enum { kPendingLimit = 3 };  // One each for input source, clipboard and menu queries.
static unsigned pending;
static TISInputSourceRef original, hex;
static bool enabled_here, active;
static CFRunLoopTimerRef transition;

static bool selected(TISInputSourceRef source) {
  TISInputSourceRef current = TISCopyCurrentKeyboardInputSource();
  if (!current) return false;
  CFStringRef a = TISGetInputSourceProperty(current, kTISPropertyInputSourceID);
  CFStringRef b = TISGetInputSourceProperty(source, kTISPropertyInputSourceID);
  bool same = a && b && CFEqual(a, b);
  CFRelease(current);
  return same;
}

// Keep the run loop available for TIS notifications and other clients.
static bool later(double delay, CFRunLoopTimerCallBack callback) {
  transition = CFRunLoopTimerCreate(NULL, CFAbsoluteTimeGetCurrent() + delay, 0, 0, 0, callback, NULL);
  if (!transition) return false;
  CFRunLoopAddTimer(CFRunLoopGetMain(), transition, kCFRunLoopDefaultMode);
  return true;
}

static void cancel_timer(void) {
  if (!transition) return;
  CFRunLoopTimerInvalidate(transition);
  CFRelease(transition);
  transition = NULL;
}

static void release_layout(CFRunLoopTimerRef timer, void *info) {
  cancel_timer();
  if (enabled_here && !selected(hex)) TISDisableInputSource(hex);
  CFRelease(hex);
  hex = NULL;
  enabled_here = false;
}

static void finish(void) {
  active = false;  // Restoring the layout can itself post a change notification.
  cancel_timer();
  if (client) {
    CFFileDescriptorInvalidate(client);
    CFRelease(client);
    client = NULL;
  }
  if (hex) {
    // A layout the user picked while typing takes precedence.
    if (original && selected(hex)) TISSelectInputSource(original);
    // TIS can report success before the change is visible. Let it settle
    // before disabling a temporary layout. A quick reopen can reuse it.
    if (!enabled_here || !later(0.5, release_layout)) release_layout(NULL, NULL);
  }
  if (original) {
    CFRelease(original);
    original = NULL;
  }
}

static bool begin(void) {
  cancel_timer();
  original = TISCopyCurrentKeyboardInputSource();
  if (!original) return false;
  if (hex) return TISSelectInputSource(hex) == noErr;
  CFArrayRef list = TISCreateInputSourceList(NULL, true);
  if (!list) return false;
  for (CFIndex i = 0; i < CFArrayGetCount(list); i++) {
    TISInputSourceRef item = (TISInputSourceRef)CFArrayGetValueAtIndex(list, i);
    CFStringRef name = TISGetInputSourceProperty(item, kTISPropertyInputSourceID);
    if (name && CFEqual(name, CFSTR("com.apple.keylayout.UnicodeHexInput"))) {
      hex = (TISInputSourceRef)CFRetain(item);
      break;
    }
  }
  CFRelease(list);
  if (!hex) return false;
  CFBooleanRef enabled = TISGetInputSourceProperty(hex, kTISPropertyInputSourceIsEnabled);
  if (!enabled) return false;
  if (!CFBooleanGetValue(enabled)) {
    if (TISEnableInputSource(hex) != noErr) return false;
    enabled_here = true;
  }
  return TISSelectInputSource(hex) == noErr;
}

static void confirm_layout(CFRunLoopTimerRef timer, void *info) {
  cancel_timer();
  if (!selected(hex)) {
    if (!timer && later(0.15, confirm_layout)) return;
    // The saved preference may have changed without the current layout.
    // Undo that request only if the user is still on the original source.
    if (selected(original)) TISSelectInputSource(original);
    finish();
    return;
  }
  int fd = CFFileDescriptorGetNativeDescriptor(client);
  if (write(fd, "U", 1) != 1) {
    finish();
    return;
  }
  active = true;
  CFFileDescriptorEnableCallBacks(client, kCFFileDescriptorReadCallBack);
}

static void changed(CFNotificationCenterRef center, void *observer, CFStringRef name,
                    const void *object, CFDictionaryRef info) {
  if (active && !selected(hex)) finish();
}

static CFFileDescriptorRef watch(int fd, CFFileDescriptorCallBack callback) {
  CFFileDescriptorRef ref = CFFileDescriptorCreate(NULL, fd, true, callback, NULL);
  if (!ref) {
    close(fd);
    return NULL;
  }
  CFRunLoopSourceRef source = CFFileDescriptorCreateRunLoopSource(NULL, ref, 0);
  if (!source) {
    CFFileDescriptorInvalidate(ref);
    CFRelease(ref);
    return NULL;
  }
  CFRunLoopAddSource(CFRunLoopGetMain(), source, kCFRunLoopDefaultMode);
  CFRelease(source);
  CFFileDescriptorEnableCallBacks(ref, kCFFileDescriptorReadCallBack);
  return ref;
}

// One request per socket. The 16-bit length reserves 0xffff for oversized text.
enum { kTextLimit = 65534 };

static void clipboard(int fd, bool get) {
  struct timeval timeout = {.tv_sec = 1};
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return;
  uint8_t data[kTextLimit + 2];
  unsigned n = 0;
  // Keep the pasteboard alive between copies. Creating and releasing the
  // last reference to a named board can discard its data along with it.
  static PasteboardRef board;
  CFDataRef text = NULL;
  CFStringRef type = CFSTR("public.utf8-plain-text");
  if (!board && PasteboardCreate(kPasteboardClipboard, &board) != noErr) return;
  PasteboardSynchronize(board);
  if (get) {
    ItemCount count = 0;
    PasteboardItemID item;
    if (PasteboardGetItemCount(board, &count) == noErr && count &&
        PasteboardGetItemIdentifier(board, 1, &item) == noErr &&
        PasteboardCopyItemFlavorData(board, item, type, &text) == noErr && text) {
      CFIndex len = CFDataGetLength(text);
      n = len > kTextLimit ? 0xffff : (unsigned)len;
      if (n <= kTextLimit) CFDataGetBytes(text, CFRangeMake(0, len), data + 2);
    }
  } else if (recv(fd, data, 2, MSG_WAITALL) == 2) {
    unsigned len = data[0] * 256u + data[1];
    if (len && len <= kTextLimit && recv(fd, data + 2, len, MSG_WAITALL) == len) {
      // Validate the entire request before replacing the user's clipboard.
      CFStringRef valid = CFStringCreateWithBytes(NULL, data + 2, len, kCFStringEncodingUTF8, false);
      if (valid) {
        CFRelease(valid);
        text = CFDataCreate(NULL, data + 2, len);
        if (text && PasteboardClear(board) == noErr &&
            PasteboardPutItemFlavor(board, (PasteboardItemID)1, type, text, 0) == noErr) n = len;
      }
    }
  }
  if (text) CFRelease(text);
  data[0] = n >> 8;
  data[1] = n & 255;
  unsigned size = get && n <= kTextLimit ? n + 2 : 2;
  for (unsigned sent = 0; sent < size;) {
    ssize_t written = write(fd, data + sent, size - sent);
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) break;
    sent += (unsigned)written;
  }
}

// Return the on-screen menu bar height as a fraction of the main display
// (0..65535). Zero means hidden, EOF means unavailable. A background app's
// status bar thickness and visibleFrame don't follow full-screen transitions.
static void menu_bar(int fd) {
  CGRect screen = CGDisplayBounds(CGMainDisplayID());
  if (screen.size.width <= 0 || screen.size.height <= 0) return;
  CFArrayRef windows = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
  if (!windows) return;
  CFIndex count = CFArrayGetCount(windows);
  int menu = CGWindowLevelForKey(kCGMainMenuWindowLevelKey);
  unsigned h = 0;
  for (CFIndex i = 0; i < count; i++) {
    CFDictionaryRef window = CFArrayGetValueAtIndex(windows, i);
    CFNumberRef layer = CFDictionaryGetValue(window, kCGWindowLayer);
    int level;
    if (!layer || !CFNumberGetValue(layer, kCFNumberIntType, &level) || level != menu) continue;
    CFDictionaryRef bounds = CFDictionaryGetValue(window, kCGWindowBounds);
    CGRect r;
    if (bounds && CGRectMakeWithDictionaryRepresentation(bounds, &r) &&
        r.origin.x == screen.origin.x && r.origin.y == screen.origin.y &&
        r.size.width == screen.size.width && r.size.height > 0 && r.size.height < screen.size.height) {
      h = (unsigned)(65535 * r.size.height / screen.size.height + 0.5);
      break;
    }
  }
  CFRelease(windows);
  if (count > 0) {
    uint8_t reply[2] = {h >> 8, h & 255};
    (void)write(fd, reply, sizeof(reply));
  }
}

// Match the HID positions produced by MacKeyMap. Never replace a live Unicode Hex session.
static bool select_ime_layout(char command) {
  if (client) return false;
  CFStringRef id = command == 'R' ? CFSTR("com.apple.keylayout.RussianWin") : CFSTR("com.apple.keylayout.US");
  const void *keys[] = {kTISPropertyInputSourceID};
  const void *values[] = {id};
  CFDictionaryRef filter = CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks,
                                              &kCFTypeDictionaryValueCallBacks);
  if (!filter) return false;
  CFArrayRef matches = TISCreateInputSourceList(filter, true);
  CFRelease(filter);
  bool ok = false;
  if (matches && CFArrayGetCount(matches)) {
    TISInputSourceRef layout = (TISInputSourceRef)CFArrayGetValueAtIndex(matches, 0);
    CFBooleanRef enabled = TISGetInputSourceProperty(layout, kTISPropertyInputSourceIsEnabled);
    if (selected(layout)) ok = true;
    else if (enabled && (CFBooleanGetValue(enabled) || TISEnableInputSource(layout) == noErr))
      ok = TISSelectInputSource(layout) == noErr;
  }
  if (matches) CFRelease(matches);
  return ok;
}

// Request a supported desktop mode for the active built-in Android display.
// Keep the current mode on ties, preserving the user's HiDPI choice.
static void fit_desktop(int fd, bool exact) {
  uint8_t bytes[8];
  size_t size = exact ? 8 : 4;
  struct timeval timeout = {.tv_sec = 1};
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      recv(fd, bytes, size, MSG_WAITALL) != (ssize_t)size) return;
  unsigned w = (bytes[0] << 8) | bytes[1], h = (bytes[2] << 8) | bytes[3];
  if (!w || !h) return;
  CGDirectDisplayID display = CGMainDisplayID();
  CGDisplayModeRef current = CGDisplayCopyDisplayMode(display);
  const void *option = kCGDisplayShowDuplicateLowResolutionModes, *yes = kCFBooleanTrue;
  CFDictionaryRef options = CFDictionaryCreate(NULL, &option, &yes, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFArrayRef modes = CGDisplayCopyAllDisplayModes(display, options);
  if (options) CFRelease(options);
  char status = 'N'; // No matching mode, rejected switch, or verified desktop.
  unsigned pw = exact ? (bytes[4] << 8) | bytes[5] : 0;
  unsigned ph = exact ? (bytes[6] << 8) | bytes[7] : 0;
  if (current && modes) {
    CGDisplayModeRef best = NULL;
    double score = INFINITY;
    for (CFIndex i = 0; i < CFArrayGetCount(modes); i++) {
      CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(modes, i);
      if (!CGDisplayModeIsUsableForDesktopGUI(m)) continue;
      double mw = CGDisplayModeGetWidth(m), mh = CGDisplayModeGetHeight(m);
      if (fabs(mw*h - mh*w) > 2.0 * fmax(fmax(w,h),fmax(mw,mh))) continue;
      if (exact && (mw != w || mh != h || CGDisplayModeGetPixelWidth(m) != pw || CGDisplayModeGetPixelHeight(m) != ph)) continue;
      double error = mac_mode_error(CGDisplayModeGetWidth(m), CGDisplayModeGetHeight(m), w, h);
      if (error + 1e-8 < score || (fabs(error-score) < 1e-8 && CGDisplayModeGetIODisplayModeID(m) == CGDisplayModeGetIODisplayModeID(current))) { best = m; score = error; }
    }
    if (best) {
      status = 'R';
      if (CGDisplayModeGetIODisplayModeID(best) == CGDisplayModeGetIODisplayModeID(current) ||
          CGDisplaySetDisplayMode(display, best, NULL) == kCGErrorSuccess) {
        CGDisplayModeRef applied = CGDisplayCopyDisplayMode(display);
        if (applied && CGDisplayModeGetIODisplayModeID(applied) == CGDisplayModeGetIODisplayModeID(best))
          status = exact ? 'D' : 'F';
        if (applied) CGDisplayModeRelease(applied);
      }
    }
  }
  if (exact) {
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(display);
    size_t x = mode ? CGDisplayModeGetPixelWidth(mode) : 0;
    size_t y = mode ? CGDisplayModeGetPixelHeight(mode) : 0;
    CFIndex count = modes ? CFArrayGetCount(modes) : 0;
    uint8_t report[] = {status, x >> 8, x, y >> 8, y, count >> 8, count};
    (void)write(fd, report, sizeof(report));
    if (mode) CGDisplayModeRelease(mode);
  } else if (status == 'F') (void)write(fd, &status, 1);
  if (modes) CFRelease(modes);
  if (current) CGDisplayModeRelease(current);
}

static void request(CFFileDescriptorRef ref, CFOptionFlags flags, void *info) {
  if (ref == client) {
    finish();  // EOF (including an app crash) ends the input session.
    return;
  }
  --pending;
  int fd = CFFileDescriptorGetNativeDescriptor(ref);
  char byte;
  if (read(fd, &byte, 1) == 1) {
    if (byte == 'D') fit_desktop(fd, true);
    if (display_only) goto done;
    if (byte == 'U' && !client) {
      client = ref;
      if (begin()) confirm_layout(NULL, NULL);
      else finish();
      return;
    }
    if ((byte == 'E' || byte == 'R') && select_ime_layout(byte)) (void)write(fd, &byte, 1);
    if (byte == 'M') menu_bar(fd);
    if (byte == 'F') fit_desktop(fd, false);
    if (byte == 'G' || byte == 'P') clipboard(fd, byte == 'G');
  }
done:
  CFFileDescriptorInvalidate(ref);
  CFRelease(ref);
}

static void connected(CFFileDescriptorRef ref, CFOptionFlags flags, void *info) {
  int fd = accept(CFFileDescriptorGetNativeDescriptor(ref), NULL, NULL);
  if (fd >= 0) {
    // ikernel resolves LOCAL_PEERPID for a guest process. The Android panel
    // lives outside the guest process table, in the app's private directory.
    int pid;
    socklen_t size = sizeof(pid);
    // Keep each watcher until its first byte or EOF, without evicting a peer.
    if (pending >= kPendingLimit ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 || errno != ESRCH) {
      close(fd);
    } else if (watch(fd, request)) ++pending;
  }
  CFFileDescriptorEnableCallBacks(ref, kCFFileDescriptorReadCallBack);
}

int main(int argc, char **argv) {
  display_only = argc == 2 && !strcmp(argv[1], "--display-only");
  // fwprep provisions one local Mac user, darwin. Keep the socket in their Library.
  if (display_only ? getuid() != 0 : getuid() != 501) return 0;
  signal(SIGPIPE, SIG_IGN);
  umask(077);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 1;
  struct sockaddr_un addr = {.sun_len = sizeof(addr), .sun_family = AF_UNIX,
                             .sun_path = "/Users/darwin/Library/.idroid-input"};
  if (display_only) strcpy(addr.sun_path, "/private/var/run/idroid-display");
  struct stat st;
  if (lstat(addr.sun_path, &st) == 0 && S_ISSOCK(st.st_mode)) unlink(addr.sun_path);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
      listen(fd, kPendingLimit) || !watch(fd, connected))
    return 1;
  if (!display_only) CFNotificationCenterAddObserver(CFNotificationCenterGetDistributedCenter(), &client, changed,
                                  kTISNotifySelectedKeyboardInputSourceChanged, NULL,
                                  CFNotificationSuspensionBehaviorDeliverImmediately);
  CFRunLoopRun();
  finish();
  return 0;
}
